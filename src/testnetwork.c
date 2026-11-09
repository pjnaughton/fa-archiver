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


#define NS_S    1000000000      // 1e9 ns per second
#define NS_US   1000            // 1e3 ns per microsecond


// Opts
static const char *ip_address = NULL;
static unsigned int port = 2048;
unsigned int message_count = 0;
double freq_rate = 10; // KHz

#define KHZ_TO_NSEC(x) (long)((double) 1 / ((x)*1000) * NS_S)

/* Advances deadline by 100 us so that we can send packets at 10kHz. */
static void advance_deadline(struct timespec *deadline)
{
    if (UINT32_MAX - deadline->tv_nsec > (long) 100 * NS_US)
        deadline->tv_nsec += KHZ_TO_NSEC(freq_rate);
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


static void prepare_payload(struct network_packet *payload, unsigned int step)
{
    uint64_t base_value = 0x0101010101010101;
    for (unsigned int i = 0; i < NUM_WORDS * NUM_PACKETS; i++)
    {
        struct fa_entry *packet_data = payload->payload + i;
        unsigned int payload_number = (i / NUM_WORDS) + 1;
        unsigned int word_number = (i % NUM_WORDS);
        uint64_t entry =
                ((base_value * payload_number) + (base_value * word_number));
        *packet_data = (struct fa_entry) {
            .x = (int32_t) entry >> 32,
            .y = (int32_t) entry
        };
    };
}


static error__t send_payload(
     int sock, const struct network_packet *payload,
    const struct timespec *deadline)
{
    struct sockaddr_in skaddr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = inet_addr(ip_address),
        .sin_port = htons((uint16_t) port),
    };
    return
        wait_for_deadline(deadline)  ?:
        TEST_IO(sendto(sock, payload, sizeof(*payload), 0,
            (struct sockaddr_in *) &skaddr, sizeof(skaddr)));
}


static error__t send_sequence(int sock)
{
    struct timespec deadline;
    error__t error = TEST_IO(clock_gettime(CLOCK_MONOTONIC, &deadline));
    for (unsigned int i = 0;
         !error && (message_count == 0 || i < message_count); i ++)
    {
        struct network_packet payload;
        prepare_payload(&payload, i);
        advance_deadline(&deadline);
        error = send_payload(sock, &payload, &deadline);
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
"Usage: %s [options]\n"
"Sends UDP packets to the fa-archiver\n"
"Options:\n"
"    -h: Show this message\n"
"    -i: Specify IP Address (default '127.0.0.1')\n"
"    -p: Specify port (default 2048)\n"
"    -m: Specify message count (default 0, signifying continuous stream)\n"
"    -f: Specify frequency of packet in KHz (default 10)"
    , argv0);
}

static error__t process_options(int *argc, char ***argv)
{
    const char *argv0 = (*argv)[0];
    error__t error = ERROR_OK;
    while (!error)
    {
        switch (getopt(*argc, *argv, "hi:p:m:f:"))
        {
            case 'h':   usage(argv0);                          exit(0);  break;
            case 'i':   ip_address = optarg;                             break;
            case 'p':   error = DO_PARSE(parse_uint, optarg, &port);     break;
            case 'm':   error =
                DO_PARSE(parse_uint, optarg, &message_count);            break;
            case 'k':   error =
                DO_PARSE(parse_double, optarg, &freq_rate);                break;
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
        TEST_OK_(argc == 0, "Incorrect number of arguments");
}


int main(int argc, char *argv[])
{
    COMPILE_ASSERT(NETWORK_PACKET_SIZE == 5126);
    error__t error = process_args(argc, argv);
    if (ip_address == NULL)
        ip_address = "127.0.0.1";
    if (error)
        usage(argv[0]);
    else
        error = send_message();

    return error_report(error);
}
