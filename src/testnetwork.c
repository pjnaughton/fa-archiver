/* Simple program for testing Network Connections. Gigabit Ethernet and local
 * UDP communication is supported */

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <unistd.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

#include "common.h"
#include "error.h"
#include "parse.h"

#include "fa_sniffer.h"
#include "network.h"
#include "libera-grouping.h"


#define NS_S    1000000000      // 1e9 ns per second
#define NS_US   1000            // 1e3 ns per microsecond


struct channel_data {
    void (*prepare_payload) (unsigned int);
    void *payload;
    size_t size;
};

static struct channel_data channel = {};

// Opts
static const char *ip_address = NULL;
static unsigned int port = 2048;
unsigned int message_count = 0;

// Args
char packet_type;
unsigned int bpm_count;

/* Advances deadline by 100 us so that we can send packets at 10kHz. */
static void advance_deadline(struct timespec *deadline)
{
    if (UINT32_MAX - deadline->tv_nsec > (long) 100 * NS_US)
        deadline->tv_nsec += (long) 100 * NS_US;    // 100 us
    if (deadline->tv_nsec >= NS_S)
    {
        deadline->tv_nsec -= NS_S;
        deadline->tv_sec += 1;
    }
}


static bool deadline_reached(
    const struct timespec *now,
    const struct timespec *deadline)
{
    return
        now->tv_sec > deadline->tv_sec  ||
        (now->tv_sec == deadline->tv_sec  &&
         now->tv_nsec >= deadline->tv_nsec);
}


static error__t wait_for_deadline(const struct timespec *deadline)
{
    struct timespec now;
    return
        TEST_IO(clock_gettime(CLOCK_MONOTONIC, &now))  ?:
        IF(!deadline_reached(&now, deadline),
            TEST_IO(clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME,
                deadline, NULL)));
}


static void prepare_libera_payload(unsigned int step)
{
    struct libera_payload *payload = channel.payload;
    for (size_t i = 0; i < bpm_count; i ++)
        payload[i] = (struct libera_payload) {
            .sum = 0,
            .x = (int32_t) (i * step),
            .y = (int32_t) (-i * step),
            .counter = (uint16_t) step,
            .status = {
                .lock_status = 1,
                .libera_id = i & LIBERAS_ID_MASK,
                .valid = 1,
            },
        };
}


static void prepare_fa_payload(unsigned int step)
{
    struct fa_packet *payload = channel.payload;
    for (size_t i = 0; i < bpm_count; i++)
        payload[i] = (struct fa_packet) {
            .id = i,
            .data = {
                .x = (int32_t) (i * step),
                .y = (int32_t) (-i * step)
            }
        };
}


static error__t send_payload(int sock, const struct timespec *deadline)
{
    struct sockaddr_in skaddr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = inet_addr(ip_address),
        .sin_port = htons((uint16_t) port),
    };
    return
        wait_for_deadline(deadline)  ?:
        TEST_IO(sendto(sock, channel.payload, channel.size, 0,
            (struct sockaddr_in *) &skaddr, sizeof(skaddr)));
}


static error__t send_sequence(int sock)
{
    struct timespec deadline;
    error__t error = TEST_IO(clock_gettime(CLOCK_MONOTONIC, &deadline));
    for (unsigned int i = 0;
         !error && (message_count == 0 || i < message_count); i ++)
    {
        channel.prepare_payload(i);
        advance_deadline(&deadline);
        error = send_payload(sock, &deadline);
    }
    return error;
}


static error__t send_message(void)
{
    int sock;
    return
        TEST_IO(sock = socket(PF_INET, SOCK_DGRAM, 0))  ?:
        send_sequence(sock);
}


static void usage(const char *argv0)
{
    printf(
"Usage: %s [options] [packet-type L|F] [bpm count]\n"
"Sends UDP packets (Libera Groupings (L) or FA entry packets (F)) for the "
"fa-archiver\n"
"Options:\n"
"    -h: Show that message\n"
"    -i: Specify IP Address (default '127.0.0.1')\n"
"    -p: Specify port (default 2048)\n"
"    -m: Specify message count (Default 0, signifying continuous stream)\n"
    , argv0);
}

static error__t initialise_channel_data(void)
{
    error__t error = ERROR_OK;
    switch (packet_type)
    {
        // Libera packets
        case 'L':
            COMPILE_ASSERT(LIBERA_BLOCK_SIZE == 16);
            channel.prepare_payload = &prepare_libera_payload;
            channel.size = bpm_count * LIBERA_BLOCK_SIZE;
            error = TEST_IO(channel.payload = malloc(channel.size));
            break;
        // FA Entry packets
        case 'F':
            channel.prepare_payload = &prepare_fa_payload;
            channel.size = bpm_count * FA_PACKET_SIZE;
            error = TEST_IO(channel.payload = malloc(channel.size));
            break;

        default:
            error = FAIL_(
                "Invalid connection type. Must be L or F, received: '%c'",
                 packet_type);
    }
    return error;
}


static error__t process_options(int *argc, char ***argv)
{
    const char *argv0 = (*argv)[0];
    error__t error = ERROR_OK;
    while (!error)
    {
        switch (getopt(*argc, *argv, "hi:p:m:"))
        {
            case 'h':   usage(argv0);                          exit(0);  break;
            case 'i':   ip_address = optarg;                             break;
            case 'p':   error = DO_PARSE(parse_uint, optarg, &port);     break;
            case 'm':   error =
                DO_PARSE(parse_uint, optarg, &message_count);            break;
            case -1:
                *argc -= optind;
                *argv += optind;
                return error;
        }
    }
    return error;
}

static error__t process_args(int argc, char *argv[])
{
    return
        DO(process_options(&argc, &argv))  ?:
        TEST_OK_(argc == 2, "Incorrect number of arguments")  ?:

        DO(packet_type = *argv[0]) ?:
        ERROR_EXTEND(DO_PARSE(parse_uint, argv[1], &bpm_count),
            "BPM count")  ?:
        IF(packet_type == 'L',
            TEST_OK_(0 < bpm_count  &&
                bpm_count <= LIBERAS_PER_DATAGRAM,
                "Invalid number of bpms"))  ?:
        initialise_channel_data();
}


int main(int argc, char *argv[])
{

    error__t error = process_args(argc, argv);
    if (ip_address == NULL)
        ip_address = "127.0.0.1";
    if (error)
        usage(argv[0]);
    else
        error = send_message();

    return error_report(error);
}
