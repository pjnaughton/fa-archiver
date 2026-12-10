#include <stdbool.h>
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stddef.h>
#include <inttypes.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <errno.h>
#include <time.h>

#include "common.h"
#include "error.h"
#include "locking.h"
#include "buffered_file.h"

#include "layout.h"
#include "archiver.h"

#include "buffer.h"
#include "reader.h"
#include "disk.h"
#include "transform.h"
#include "decimate.h"
#include "sniffer.h"
#include "list.h"
#include "disk_writer.h"
#include "subscribe.h"

#include "socket_server.h"

/* String used to report protocol version in response to CV command. */
#define PROTOCOL_VERSION    "2"

#define MAX_LINE_SIZE 2048

/* Block buffer for full resolution FA data. */
static struct buffer *fa_block_buffer;

/* If set the debug commands are enabled.  These are normally only enabled for
 * debugging, as we don't want to allow external users to normally have this
 * control over the server. */
static bool debug_commands;

/* Just for reporting with the CE command. */
static unsigned int events_fa_id;

/* Name annouced to clients for C? command. */
static const char *server_name;

static pthread_t server_thread;
static int server_socket;

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */
/* Client list management. */

static pthread_mutex_t client_mutex = PTHREAD_MUTEX_INITIALIZER;

static LIST_HEAD(client_list);

struct client_info
{
    struct list_head list;
    struct timespec ts;             // Time client connection completed
    char name[64];                  // Socket address of client
    int sock;
    struct buffered_file *file;     // Command sent by client
};

/* Macro for walking lists of client_info structures. */
#define for_clients(cursor, clients) \
    list_for_each_entry(struct client_info, list, client, clients)

static struct client_info *add_client(int sock)
{
    struct client_info *client = calloc(1, sizeof(struct client_info));
    client->sock = sock;
    clock_gettime(CLOCK_REALTIME, &client->ts);
    WITH_MUTEX(client_mutex)
    {
         list_add(&client->list, &client_list);
    }
    return client;
}

/* Removes departing client from connection list. */
static void remove_client(struct client_info *client)
{
    WITH_MUTEX(client_mutex)
    {
        list_del(&client->list);
    }
    free(client);
}

/* Grabs a snapshot of the client list.  To avoid complications with
 * synchronisation the entire client list is copied wholesale. */
static void copy_clients(struct list_head *clients)
{
    WITH_MUTEX(client_mutex)
    {
        for_clients(client, &client_list)
        {
            struct client_info *copy = malloc(sizeof(struct client_info));
            memcpy(copy, client, sizeof(struct client_info));
            list_add(&copy->list, clients);
        }
    }
}

/* Releases a client list previously created by copy_clients(). */
static void delete_clients(struct list_head *clients)
{
    while (clients->next != clients)
    {
        struct client_info *client =
            container_of(clients->next, struct client_info, list);
        list_del(&client->list);
        free(client);
    }
}


/* Converts connected socket to a printable identification string. */
static error__t get_client_name(int sock, char client_name[], size_t length)
{
    struct sockaddr_in name;
    socklen_t namelen = sizeof(name);
    return
        TEST_IO(getpeername(sock, (struct sockaddr *) &name, &namelen))  ?:
        DO(
            /* Consider using inet_ntop() here.  However doesn't include the
             * port number, so probably not so interesting until IPv6 in use. */
            uint8_t *ip = (uint8_t *) &name.sin_addr.s_addr;
            snprintf(client_name, length, "%u.%u.%u.%u:%u",
                ip[0], ip[1], ip[2], ip[3], ntohs(name.sin_port))
        );
}

error__t get_client_socket(const char *client_name, int *sock)
{
    for_clients(client, &client_list)
    {
        if (strcmp(client->name, client_name) == 0)
        {
            *sock = client->sock;
            return ERROR_OK;
        }
    }
    return FAIL_("No client with name \"%s\"", client_name);
}

/* Adds newly connected client to list of connections. */
/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */
/* Formatting */

static double get_mean_frame_rate(void)
{
    const struct disk_header *header = get_header();
    return (1e6 * header->major_sample_count) / header->last_duration;
}


static bool write_index_timestamp(struct buffered_file *file, uint64_t timestamp)
{
    timestamp = timestamp_to_index_ts(timestamp);
    return bf_write_formatted_string(file, "%"PRIu64".%06"PRIu64"\n",
        timestamp / 1000000, timestamp % 1000000);
}


static bool write_mask(struct buffered_file *file)
{
    const struct disk_header *header = get_header();
    char string[RAW_MASK_BYTES + 1];
    format_raw_mask(&header->archive_mask, header->fa_field_count, string);
    return bf_write_formatted_string(file, "%s\n", string);
}

static error__t write_status(struct buffered_file *file)
{
    struct io_status status;
    return
        TEST_OK_(
            get_sniffer_status(&status), "Failed to get sniffer status") ?:
        TEST_OK_(
            bf_write_formatted_string(file, "%u %u %u %u %u %u %u %u\n",
                status.status, status.partner,
                status.last_interrupt, status.frame_errors,
                status.soft_errors, status.hard_errors,
                status.running, status.overrun),
            "Failed to format string");
}

/* Reports list of all currently connected clients. */
static error__t report_clients(struct buffered_file *file, const char *buff)
{
    /* Walking the list of clients is a bit of a challenge: it's changing under
     * our feet, and we can't hold it locked as we walk it, as sending our
     * report can take time.  Instead for simplicitly we grab a copy of the list
     * under the lock. */
    LIST_HEAD(clients);
    copy_clients(&clients);

    error__t error = ERROR_OK;
    for_clients(client, &clients)
    {
        struct tm tm;
        error =
            TEST_OK(gmtime_r(&client->ts.tv_sec, &tm))  ?:
            TEST_OK(bf_write_formatted_string(file,
                "%4d-%02d-%02dT%02d:%02d:%02d.%03ldZ %s: %s\n",
                tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                tm.tm_hour, tm.tm_min, tm.tm_sec,
                client->ts.tv_nsec / 1000000, client->name, buff));
        if (error)
            break;
    }

    delete_clients(&clients);
    return error;
}

/* Logs error message and reports error to client. */
static void report_error(
    int sock, const char *client_name, const char *error_message)
{
    log_error("Client %s error sent: %s", client_name, error_message);
    // Report the error directly through the socket as the buffered_file may
    // refuse to send due to the error
    char error_buff[MAX_LINE_SIZE];
    snprintf(error_buff, MAX_LINE_SIZE, "ERROR: %s", error_message);
    error_report(TEST_OK_(
        strlen(error_buff) == (size_t)
            write(sock, error_buff, strlen(error_buff)),
        "Failed to report error to the client"));
}

/* Called if command not recognised. */
static error__t process_error(
    struct buffered_file *file, char *client_name, const char *buf)
{
    int sock = 0;
    return
        get_client_socket(client_name, &sock)  ?:
        DO(report_error(sock, client_name, "Invalid command"));
}


/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */
/* Command management. */

/* These commands are only available if enabled on the command line.
 * The following commands are supported:
 *
 *  Q   Closes archive server
 *  H   Halts data capture (only sensible for debug use)
 *  R   Resumes halted data capture
 *  I   Interrupts data capture (by sending halt command to hardware)
 *  D   Disables writing to disk, leaves all other functions running
 *  E   Reenables writing to disk.
 *  S   Returns current data capture enable flags as a pair of numbers:
 *      capture_enable      0 => Data capture blocked by DH command
 *      disk_enable         0 => Writing to disk blocked by DD command
 */
static error__t process_debug_command(
    struct buffered_file *file, char *client_name, const char *buf)
{
    if (!debug_commands)
        return FAIL_("Debug commands are not enabled");

    error__t error = ERROR_OK;
    for (buf ++; !error  &&  *buf != '\0'; buf ++)
    {
        switch (*buf)
        {
            case 'Q':
                log_message("Shutdown command received");
                shutdown_archiver();
                error = TEST_OK(
                    bf_write_formatted_string(file, "Shutdown\n"));
                break;
            case 'H':
                log_message("Temporary halt command received");
                enable_buffer_write(fa_block_buffer, false);
                error = TEST_OK(
                    bf_write_formatted_string(file, "Halted\n"));
                break;
            case 'R':
                log_message("Resume command received");
                enable_buffer_write(fa_block_buffer, true);
                error = TEST_OK(
                    bf_write_formatted_string(file, "Resumed\n"));
                break;
            case 'I':
                log_message("Interrupt command received");
                error =
                    interrupt_sniffer()  ?:
                    TEST_OK(bf_write_formatted_string(file, "Interrupted\n"));
                break;
            case 'D':
                log_message("Disabling writing to disk");
                enable_disk_writer(false);
                error = TEST_OK(
                    bf_write_formatted_string(file, "Disabled\n"));
                break;
            case 'E':
                log_message("Enabling writing to disk");
                enable_disk_writer(true);
                error = TEST_OK(
                    bf_write_formatted_string(file, "Enabled\n"));
                break;
            case 'S':
                error = TEST_OK(
                    bf_write_formatted_string(file, "%d %d\n",
                        buffer_write_enabled(fa_block_buffer),
                        disk_writer_enabled()));
                break;

            default:
                error = FAIL_("Unknown command");
                break;
        }
        if (error_discard(error))
            error = FAIL_("Failed to execute command '%c'", *buf);
    }
    return error;
}

/* The C command prefix is followed by a sequence of one letter commands, and
 * each letter receives a one line response (except for the I command).  The
 * following commands are supported:
 *
 *  F   Returns current sample frequency
 *  d   Returns first decimation
 *  D   Returns second decimation
 *  T   Returns earliest available timestamp
 *  U   Returns the latest available timestamp
 *  V   Returns protocol identification string
 *  M   Returns configured capture mask
 *  C   Returns live decimation factor if available
 *  K   Returns FA sample count
 *  P   Returns the sizes for every field
 *  s   Returns the input sample count
 *  S   Returns the majot sample count
 *  O   Returns detailed sniffer status.  The numbers returned are:
 *          hardware link status        1 => ok, 2, 3 => link fault
 *          link partner                or 1023 if no connection
 *          last interrupt code         1 => running normally
 *          frame error count
 *          soft error count
 *          hard error count
 *          run state                   1 => Currently fetching data
 *          overrun                     1 => Halted due to buffer overrun
 *  E   Returns event mask FA id or -1 if not specied
 *  N   Returns server name configured on startup
 *  I   Returns list of all conected clients, one client per line.
 *  L   Returns list of FA ids and their descriptions
 */


static error__t process_command(
    struct buffered_file *file, char *client_name, const char *buf)
{
    const struct disk_header *header = get_header();
    error__t error = ERROR_OK;
    for (buf ++; !error  &&  *buf != '\0'; buf ++)
    {
        switch (*buf)
        {
            case 'F':
                error = TEST_OK(
                    bf_write_formatted_string(file,
                        "%f\n", get_mean_frame_rate()));
                break;
            case 'd':
                error = TEST_OK(
                    bf_write_formatted_string(file,
                         "%"PRIu32"\n", 1 << header->first_decimation_log2));
                break;
            case 'D':
                error = TEST_OK(
                    bf_write_formatted_string(file,
                         "%"PRIu32"\n", 1 << header->second_decimation_log2));
                break;
            case 'T':
                error = TEST_OK(
                    write_index_timestamp(file, 1));
                break;
            case 'U':
                error = TEST_OK(
                    write_index_timestamp(file, (uint64_t)-1));
                break;
            case 'V':
                error = TEST_OK(
                    bf_write_formatted_string(file, PROTOCOL_VERSION "\n"));
                break;
            case 'M':
                error = TEST_OK(
                    write_mask(file));
                break;
            case 'C':
                error = TEST_OK(
                    bf_write_formatted_string(file,
                        "%u\n", get_decimation_factor()));
                break;
            case 's':
                error = TEST_OK(
                    bf_write_formatted_string(file, "%u\n",
                        header->input_sample_count));
                break;
            case 'S':
                error = TEST_OK(
                    bf_write_formatted_string(file, "%u\n",
                        header->major_sample_count));
                break;
            case 'P':
                // We send the packet as raw data as this is potentially much
                // larger than the bf's buffer.
                error = TEST_OK(bf_write_block(
                    file, header->packet_string, strlen(header->packet_string))
                );
                break;
            case 'O':
                error = write_status(file);
                break;
            case 'I':
                error = report_clients(file, buf);
                break;
            case 'K':
                error = TEST_OK(
                    bf_write_formatted_string(
                        file, "%u\n", header->fa_field_count));
                break;
            case 'E':
                error = TEST_OK(
                    bf_write_formatted_string(file, "%d\n", events_fa_id));
                break;
            case 'N':
                error =
                    TEST_OK(bf_write_formatted_string(file, "%s\n",
                        server_name ? server_name : "Unknown server name"));
                break;
            case 'L':
                error = TEST_OK(
                    write_fa_ids(file, &header->archive_mask));
                break;
            default:
                error = FAIL_("Unknown command");
                break;
        }
        if (error_discard(error))
            error = FAIL_("Failed to execute command '%c'", *buf);
    }
    return error;
}


typedef error__t (*command_t)(
    struct buffered_file *file, char *client_name, const char *buf);

struct command_entry {
    const char id;
    command_t cmd;
};

static const struct command_entry command_table[] = {
    { 'C', process_command },
    { 'R', process_read },
    { 'S', process_subscribe },
    { 'D', process_debug_command },
    { 0, process_error }
};


/* Looks up command character in command_table above. */
static command_t lookup_command(char ch)
{
    const struct command_entry *command = command_table;
    while (command->id  &&  command->id != ch)
        command += 1;
    return command->cmd;
}


/* Command successfully read, dispatch it to the appropriate handler. */
static void dispatch_command(
    struct client_info *client, const char *buf)
{
    log_message("Client %s command: \"%s\"", client->name, buf);
    command_t command = lookup_command(buf[0]);
    error__t error = command(client->file, client->name, buf);

    if (error)
        report_error(client->sock, client->name, error_format(error));
}


/* Using cork should be harmless and should increase write efficiency. */
error__t set_socket_cork(const char *client_name, bool cork)
{
    int _cork = cork;       // In case sizeof(bool) isn't sizeof(int)
    int sock = 0;
    return
        get_client_socket(client_name, &sock)  ?:
        TEST_IO(setsockopt(sock, SOL_TCP, TCP_CORK, &_cork, sizeof(_cork)));
}


/* Sets socket receive and transmit timeouts.  Used so we don't have threads
 * hanging waiting for users to complete sending their commands and to receive
 * their data.  See socket(7) for documentation of SO_RCVTIMEO option. */
static error__t set_socket_timeout(int sock, int rx_secs, int tx_secs)
{
    struct timeval rx_timeout = { .tv_sec = rx_secs, .tv_usec = 0 };
    struct timeval tx_timeout = { .tv_sec = tx_secs, .tv_usec = 0 };
    return
        TEST_IO(setsockopt(
            sock, SOL_SOCKET, SO_RCVTIMEO, &rx_timeout, sizeof(rx_timeout)))  ?:
        TEST_IO(setsockopt(
            sock, SOL_SOCKET, SO_SNDTIMEO, &tx_timeout, sizeof(tx_timeout)));
}


static void *process_connection(void *context)
{
    int scon = (int)(intptr_t) context;
    struct client_info *client = add_client(scon);
    client->file = bf_create_file(scon, MAX_LINE_SIZE, MAX_LINE_SIZE);

    /* Retrieve client address so we can log all messages associated with this
     * client with the appropriate address. */
    get_client_name(scon, client->name, sizeof(client->name));

    /* Read the command, required to be one line terminated by \n, and dispatch
     * to the appropriate handler.  Any errors are handled locally and are
     * reported below. */
     char line[MAX_LINE_SIZE];
     error__t error =
        set_socket_cork(client->name, true)  ?:
        set_socket_timeout(scon, 1, 10);

    if (error)
        /* Any errors seen at this stage are reported back to the client. */
        report_error(client->sock, client->name, error_format(error));
    else
        /* Past this point only dispatch_command() can communicate with the
         * client, any further errors it needs to handle. */
        while (bf_read_line(client->file, line, sizeof(line), true))
            dispatch_command(client, line);

    bf_destroy_file(client->file);

    /* Uncork the socket before closing to ensure any remaining data is sent.
     * It seems that if we close the socket with cork enabled and unread
     * incoming data then the tail end of the sent data stream can be lost. */
    set_socket_cork(client->name, false);
    IGNORE(TEST_IO(close(scon)));

    remove_client(client);
    return NULL;
}


static void *run_server(void *context)
{
    int sock = (int)(intptr_t)context;
    /* Note that we need to create the spawned threads with DETACHED attribute,
     * otherwise we accumlate internal joinable state information and eventually
     * run out of resources. */
    pthread_attr_t attr;
    ASSERT_PTHREAD(pthread_attr_init(&attr));
    ASSERT_PTHREAD(pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED));

    int scon;
    pthread_t thread;
    while (!TEST_IO(scon = accept(sock, NULL, NULL)))
        IGNORE(TEST_PTHREAD(pthread_create(&thread, &attr,
            process_connection, (void *) (intptr_t)scon)));
    return NULL;
}



error__t initialise_server(
    struct buffer *fa_buffer, struct buffer *decimated,
    unsigned int _events_fa_id, const char *_server_name,
    const char *bind_address, int port, bool extra, bool reuseaddr)
{
    initialise_subscribe(fa_buffer, decimated);
    fa_block_buffer = fa_buffer;
    events_fa_id = _events_fa_id;
    server_name = _server_name;
    debug_commands = extra;

    struct sockaddr_in sin = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = INADDR_ANY,
        .sin_port = htons((uint16_t) port)
    };
    int reuse = 1;
    return
        IF(bind_address,
            TEST_OK_(inet_aton(bind_address, &sin.sin_addr),
                "Malformed listening address"))  ?:
        TEST_IO(server_socket = socket(AF_INET, SOCK_STREAM, 0))  ?:
        IF(reuseaddr,
            TEST_IO(setsockopt(server_socket, SOL_SOCKET, SO_REUSEADDR,
                &reuse, sizeof(reuse))))  ?:
        TEST_IO_(
            bind(server_socket, (struct sockaddr *) &sin, sizeof(sin)),
            "Unable to bind to server socket")  ?:
        TEST_IO(listen(server_socket, 5))  ?:
        DO(log_message("Server listening on port %d", port));
}

error__t start_server(void)
{
    return TEST_PTHREAD(pthread_create(
        &server_thread, NULL, run_server, (void *) (intptr_t) server_socket));
}

void terminate_server(void)
{
    IGNORE(TEST_PTHREAD(pthread_cancel(server_thread)));
    /* We probably need to kill all the client threads. */
}
