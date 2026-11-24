/* Archiver program for capturing data from FA sniffer and writing to disk.
 * Also makes the continuous data stream available over a dedicated socket.
 *
 * Copyright (c) 2011 Michael Abbott, Diamond Light Source Ltd.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
 *
 * Contact:
 *      Dr. Michael Abbott,
 *      Diamond Light Source Ltd,
 *      Diamond House,
 *      Chilton,
 *      Didcot,
 *      Oxfordshire,
 *      OX11 0DE
 *      michael.abbott@diamond.ac.uk
 */

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <semaphore.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <fenv.h>
#include <pthread.h>

#include "common.h"
#include "error.h"
#include "parse.h"
#include "buffered_file.h"

#include "buffer.h"
#include "fa_sniffer.h"
#include "sniffer.h"
#include "mask.h"
#include "disk.h"
#include "disk_writer.h"
#include "socket_server.h"
#include "transform.h"
#include "archiver.h"
#include "reader.h"
#include "decimate.h"
#include "replay.h"
#include "network.h"
#include "ethernet.h"
#include "indexer.h"


#define K               1024

/* Circular buffer between FA device and consumers.  The correct size here is a
 * little delicate... */
#define BUFFER_BLOCKS   64


/*****************************************************************************/
/*                               Option Parsing                              */
/*****************************************************************************/

/* If true then the archiver runs as a daemon with all messages written to
 * syslog. */
static bool daemon_mode = false;
static char *argv0;
/* Name of FA sniffer device. */
static const char *fa_sniffer_device = "/dev/fa_sniffer0";
/* Name of archive store, must be specified. */
static char *output_filename;
/* If set, the PID is written to this file, and the archiver can then be
 * interrupted with the command
 *      kill $(cat $pid_filename)   */
static char *pid_filename = NULL;
/* If set the sniffer thread will run at boosted priority. */
static bool boost_priority = false;
/* In memory buffer. */
static unsigned int buffer_blocks = BUFFER_BLOCKS;
/* Socket used for serving remote connections. */
static int server_socket = 8888;
/* Socket of the incoming fa-data stream */
static int network_port = 2048;
/* Decimation configuration file. */
static const char *decimation_config = NULL;
/* File from which to load list of FA ids. */
static const char *fa_id_list = NULL;
/* Network interface */
static const char *network_interface = "lo";
/* Selects data source. */
static enum sniffer_source {
    SNIFFER_UNSET,          // Default unset value
    SNIFFER_DEVICE,         // Standard sniffer device /dev/fa_sniffer0 etc
    SNIFFER_REPLAY,         // Replay sniffer data from file
    SNIFFER_NETWORK,        // Sniff from a UDP socket
    SNIFFER_ETHERNET,       // Zero-copy ethernet sniffer
    SNIFFER_NONE,           // No data source
} sniffer_source = SNIFFER_UNSET;
/* If set enables extra socket server commands for debug control. */
static bool extra_commands = false;
/* Enables logging of routine events and incoming commands. */
static bool verbose = true;
/* Enable SO_REUSEADDR option on listening socket. */
static bool reuseaddr = false;
/* Specify address to bind server socket to. */
static const char *server_bind_address = NULL;
/* Specify server name announced to clients. */
static const char *server_name = "";
/* If non zero, identifies FA id used for event stream. */
static unsigned int events_fa_id = (unsigned int) -1;


static void usage(void)
{
    printf(
"Usage: %s [options] <archive-file>\n"
"Captures continuous FA streaming data to the specified <archive-file>.\n"
"\n"
"Options:\n"
"    -c:  Specify decimation configuration file.  If this is specified then\n"
"         streaming decimated data will be available for subscription.\n"
"    -l:  Specify list of FA ids for reporting to clients\n"
"    -n:  Specify server name to announce to clients\n"
"    -d:  Specify device to use for FA sniffer (default /dev/fa_sniffer0)\n"
"    -r   Run sniffer thread at boosted priority.  Needs real time support\n"
"    -b:  Specify number of buffered input blocks (default %u)\n"
"    -q   Quiet operation, only log errors\n"
"    -t   Output timestamps with logs.  No effect when logging to syslog\n"
"    -D   Run as a daemon\n"
"    -p:  Write PID to specified file\n"
"    -s:  Specify server socket (default 8888)\n"
"    -B:  Bind server socket to specified address (otherwise listens on all)\n"
"    -F:  Run dummy sniffer with canned data.\n"
"    -e:  Specify event code FA id\n"
"    -X   Enable extra commands (debug only)\n"
"    -R   Set SO_REUSEADDR on listening socket, debug use only\n"
"    -U   Use network as data source (Specify port using -S)\n"
"    -E   Use ethernet network interface as data source (Zero-copy; Specify \n"
"             interface using -I)\n"
"    -S:  If -U set: Specify the data source socket (default %u)\n"
"    -I:  Specify ethernet interface (Default '%s')\n"
"    -N   Run without data source, archive effectively read-only\n"
        , argv0, buffer_blocks, network_port, network_interface);
}


static error__t set_sniffer_source(enum sniffer_source source)
{
    return
        TEST_OK_(sniffer_source == SNIFFER_UNSET,
            "Data source already specified")  ?:
        DO(sniffer_source = source);
}

static error__t process_options(int *argc, char ***argv)
{
    argv0 = (*argv)[0];
    error__t error = ERROR_OK;
    while (!error)
    {
        switch (getopt(*argc, *argv, "+hc:l:n:d:rb:qtDp:s:F:B:XRUEGS:N:I:"))
        {
            case 'h':   usage();                                       exit(0);
            case 'c':   decimation_config = optarg;                    break;
            case 'n':   server_name = optarg;                          break;
            case 'l':   fa_id_list = optarg;                           break;
            case 'r':   boost_priority = true;                         break;
            case 'q':   verbose = false;                               break;
            case 't':   timestamp_logging(true);                       break;
            case 'D':   daemon_mode = true;                            break;
            case 'p':   pid_filename = optarg;                         break;
            case 'X':   extra_commands = true;                         break;
            case 'R':   reuseaddr = true;                              break;
            case 'B':   server_bind_address = optarg;                  break;
            case 'd':
                fa_sniffer_device = optarg;
                error = set_sniffer_source(SNIFFER_DEVICE);            break;
            case 'F':
                fa_sniffer_device = optarg;
                error = set_sniffer_source(SNIFFER_REPLAY);            break;
            case 'N':   error = set_sniffer_source(SNIFFER_NONE);      break;
            case 'U':   error = set_sniffer_source(SNIFFER_NETWORK);   break;
            case 'E':   error = set_sniffer_source(SNIFFER_ETHERNET);  break;
            case 'I':   network_interface = optarg;                    break;
            case 'e':
                error = ERROR_EXTEND(DO_PARSE(
                    parse_uint, optarg, &events_fa_id), "Event code id");
                break;
            case 'b':
                error = ERROR_EXTEND(DO_PARSE(
                    parse_uint, optarg, &buffer_blocks), "buffer blocks");
                break;
            case 's':
                error = ERROR_EXTEND(DO_PARSE(
                    parse_int, optarg, &server_socket), "Server socket");
                break;
            case 'S':
                error = ERROR_EXTEND(DO_PARSE(
                    parse_int, optarg, &network_port), "Input data socket");
                break;
            default:
                error = FAIL_("Try `%s -h` for usage\n", argv0);
                break;
            case -1:
                *argc -= optind;
                *argv += optind;
                return error;
        }
    }
    return error;
}

static error__t process_args(int argc, char **argv)
{
    error__t error =
        process_options(&argc, &argv)  ?:
        TEST_OK_(argc == 1, "Try `%s -h` for usage", argv0);

    output_filename = argv[0];
    verbose_logging(verbose);
    return error;
}

/*****************************************************************************/
/*                            Startup and Control                            */
/*****************************************************************************/


static sem_t shutdown_semaphore;


/* Wait for shutdown semaphore to be notified. */
static void wait_for_exit(void)
{
    /* Wait for a shutdown signal.  Ignore the signal, instead waiting for the
     * clean shutdown request. */
    while (sem_wait(&shutdown_semaphore) == -1  &&  errno != EINTR)
        ; /* Repeat wait while we see EINTR. */
}


void shutdown_archiver(void)
{
    ASSERT_IO(sem_post(&shutdown_semaphore));
}


static void at_exit(int signum)
{
    shutdown_archiver();
}

static error__t initialise_signals(void)
{
    sigset_t signal_mask;
    struct sigaction do_shutdown = {
        .sa_handler = at_exit, .sa_flags = SA_RESTART };
    struct sigaction do_ignore = {
        .sa_handler = SIG_IGN, .sa_flags = SA_RESTART };
    return
        TEST_IO(sem_init(&shutdown_semaphore, 0, 0))  ?:

        /* Make sure that we can actually see the signals we're going handle,
         * and block everything else. */
        TEST_IO(sigfillset(&signal_mask))  ?:
        TEST_IO(sigdelset(&signal_mask, SIGHUP))  ?:
        TEST_IO(sigdelset(&signal_mask, SIGINT))  ?:
        TEST_IO(sigdelset(&signal_mask, SIGTERM))  ?:
        TEST_IO(sigprocmask(SIG_SETMASK, &signal_mask, NULL))  ?:

        TEST_IO(sigfillset(&do_shutdown.sa_mask))  ?:
        /* Catch the usual interruption signals and use them to trigger an
         * orderly shutdown. */
        TEST_IO(sigaction(SIGHUP,  &do_shutdown, NULL))  ?:
        TEST_IO(sigaction(SIGINT,  &do_shutdown, NULL))  ?:
        TEST_IO(sigaction(SIGTERM, &do_shutdown, NULL))  ?:
        /* When acting as a server we need to ignore SIGPIPE, of course. */
        TEST_IO(sigaction(SIGPIPE, &do_ignore,   NULL));
}


static error__t initialise_sniffer(
    struct buffer *fa_block_buffer, unsigned int fa_entry_count)
{
    const struct sniffer_context *sniffer_context = NULL;
    error__t error = ERROR_OK;
    switch (sniffer_source)
    {
        case SNIFFER_UNSET:
        case SNIFFER_DEVICE:
            error = initialise_sniffer_device(
                fa_sniffer_device, fa_entry_count, &sniffer_context);
            break;
        case SNIFFER_REPLAY:
            error = initialise_replay(
                fa_sniffer_device, fa_entry_count, &sniffer_context);
            break;
        case SNIFFER_NETWORK:
            error = initialise_network(
                fa_entry_count, network_port, &sniffer_context);
            break;
        case SNIFFER_ETHERNET:
            error = initialise_ethernet(
                fa_entry_count, network_interface, &sniffer_context);
            break;
        case SNIFFER_NONE:
            error = initialise_empty_sniffer(&sniffer_context);
            break;
    }
    if (!error && sniffer_context)
        configure_sniffer(fa_block_buffer, sniffer_context);

    return error;
}


static error__t maybe_daemonise(void)
{
    int pid_file = -1;
    char pid[32];
    error__t error =
        /* The logic here is a little odd: we want to check that we can write
         * the PID file before daemonising, to ensure that the caller gets the
         * error message if daemonising fails, but we need to write the PID file
         * afterwards to get the right PID. */
        IF(pid_filename,
            TEST_IO_(pid_file = open(
                pid_filename, O_WRONLY | O_CREAT | O_EXCL, 0644),
                "PID file already exists: is archiver already running?"))  ?:
        IF(daemon_mode,
            /* Don't chdir to / so that we can unlink(pid_filename) at end. */
            TEST_IO(daemon(true, false))  ?:
            DO(start_logging("FA archiver")))  ?:
        IF(pid_filename,
            DO(sprintf(pid, "%d", getpid()))  ?:
            TEST_IO(write(pid_file, pid, strlen(pid))));
    if (pid_file != -1)
        TEST_IO(close(pid_file));
    return error;
}


/* Separate thread used to read exit command from stdin.  This allows the main
 * thread to simply block on the shutdown semaphore. */
static void *run_command_loop(void *context)
{
    char line[80];
    while (fgets(line, sizeof(line), stdin))
    {
        if (strcmp(line, "exit\n") == 0)
            break;
        printf("The only command is exit (or Ctrl-D)\n");
        printf("> ");
    }

    /* Shutdown command received. */
    shutdown_archiver();
    return NULL;
}


static void run_archiver(void)
{
    log_message("Started");
    wait_for_exit();

    log_message("Shutting down");
    terminate_server();
    terminate_sniffer();
    if (decimation_config)
        terminate_decimation();
    terminate_disk_writer();
    if (pid_filename)
        IGNORE(TEST_IO(unlink(pid_filename)));
    log_message("Shut Down");
}


int main(int argc, char **argv)
{
    uint32_t input_block_size, fa_entry_count;
    struct buffer *fa_block_buffer;
    struct buffer *decimated_buffer = NULL;
    pthread_t exit_thread;
    error__t error =
        process_args(argc, argv)  ?:
        initialise_disk_writer(
            output_filename, &input_block_size, &fa_entry_count,
            events_fa_id)  ?:
        initialise_indexer(
            fa_id_list, fa_entry_count, &get_header()->archive_mask)  ?:
        create_buffer(&fa_block_buffer, input_block_size, buffer_blocks)  ?:
        TEST_OK_(
            events_fa_id == (unsigned int) -1 || events_fa_id < fa_entry_count,
            "Event id out of range")  ?:
        IF(decimation_config,
            initialise_decimation(
                decimation_config, fa_block_buffer, &decimated_buffer,
                fa_entry_count, events_fa_id))  ?:
        initialise_sniffer(fa_block_buffer, fa_entry_count) ?:
        initialise_server(
            fa_block_buffer, decimated_buffer, events_fa_id, server_name,
            server_bind_address, server_socket, extra_commands, reuseaddr)  ?:
        DO(initialise_reader(output_filename))  ?:

        maybe_daemonise()  ?:
        initialise_signals()  ?:

        /* All the thread initialisation must be done after daemonising, as of
         * course threads don't survive across the daemon() call!  Alas, this
         * means that many startup errors go into syslog rather than stderr. */
        start_disk_writer(fa_block_buffer)  ?:
        start_sniffer(boost_priority)  ?:
        IF(decimation_config, start_decimation())  ?:
        start_server()  ?:

        IF(!daemon_mode,
            /* In interactive mode spawn a separate thread to receive the
             * orderly exit command. */
            TEST_PTHREAD(pthread_create(
                &exit_thread, NULL, run_command_loop, NULL)))  ?:
        DO(run_archiver());

    return error_report(error);
}
