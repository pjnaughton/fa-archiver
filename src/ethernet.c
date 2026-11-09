#include <stddef.h>
#include <stdio.h>
#include <signal.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdbool.h>
#include <sys/ioctl.h>
#include <sys/poll.h>
#include <unistd.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <netinet/in.h>
#include <netinet/if_ether.h>
#include <net/if.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <arpa/inet.h>
#include <errno.h>
#include <stdatomic.h>

#include "common.h"
#include "error.h"

#include "fa_sniffer.h"
#include "sniffer.h"
#include "network.h"
#include "buffer.h"

#include "ethernet.h"

#define K  1024u
#define M  (1024u*1024u)

#define MAX_INTERFACE_LENGTH 16
// Interface for data capture (from ifconfig)
static char net_if[MAX_INTERFACE_LENGTH];
// Needs to be comfortably larger than a single packet
static const  unsigned int frame_size = 8 * K;
// Must be a multiple of page size
static const unsigned int block_size = 4 * M;
// Data transfer rate of 800Mb/s (packet of 8Kb at 100KHz),
// max time before packet is dropped = DTR / total block size
// Lets say 500ms => total block size = ~400Mb
// 400Mb / block_size ~ 100
static const unsigned int block_nr = 64;
static const unsigned int frame_nr = (block_size / frame_size) * block_nr;

static unsigned int fa_entry_count;

struct ring {
    struct iovec *rd;
    uint8_t *map;
    struct tpacket_req3 req;
};


static struct ring ring;

/* ************************************************************************* */
/* Socket Config */

static struct tpacket_stats_v3 stats;
static unsigned int stats_len = sizeof(stats);


#define LDB \
    (BPF_LD | BPF_B | BPF_ABS)

#define JEQ \
    (BPF_JMP | BPF_JEQ | BPF_K)

#define RET \
    (BPF_RET | BPF_K)

#define ACCEPT_PACKET \
    BPF_STMT(RET, 0xFFFFFFFF)

#define REJECT_PACKET \
    BPF_STMT(RET, 0x00000000)

// Using SOCK_DGRAM the start byte is the IP Header.
// The jumps are relative
static struct sock_filter filter[] = {
    BPF_STMT(LDB, 9),                  // Load IP Protocol in K
    BPF_JUMP(JEQ, IPPROTO_UDP, 0, 1),  // Test if Ip Protocol is UDP
    ACCEPT_PACKET,
    REJECT_PACKET
};

static struct sock_fprog bpf = {
    .len = ARRAY_SIZE(filter),
    .filter = filter
};

static int eth_socket;

static struct pollfd pfd;

static volatile sig_atomic_t interrupted = false;


/* ************************************************************************* */
/* IO Buffers */


static void init_ring(void)
{
    memset(&ring, 0, sizeof(ring));
    struct tpacket_req3 *req = &(ring.req);
    req->tp_block_size = block_size;
    req->tp_frame_size = frame_size;
    req->tp_block_nr   = block_nr;
    req->tp_frame_nr   = frame_nr;
}


static error__t map_io_buffers(void)
{
    error__t error =
        TEST_IO_(
            ring.map = mmap(
                NULL, (size_t)ring.req.tp_block_size * ring.req.tp_block_nr,
                PROT_READ | PROT_WRITE, MAP_SHARED, eth_socket, 0),
            "Failed to map to memory");
        TEST_IO_(ring.rd = malloc(ring.req.tp_block_nr * sizeof(*ring.rd)),
            "Failed to allocate memory");

    for (unsigned i = 0; !error  &&  i < ring.req.tp_block_nr; i++)
        ring.rd[i] = (struct iovec) {
            .iov_base = ring.map + (size_t)i * ring.req.tp_block_size,
            .iov_len  = ring.req.tp_block_size
        };

    return error;
}


static void init_pollfd(void)
{
    pfd = (struct pollfd) {
        .fd = eth_socket,
        .events = POLLIN | POLLERR,
        .revents = 0
    };
}

/* ************************************************************************* */
/* Socket functions */

static error__t open_socket(void)
{
    /* Interface configuration  */
    struct ifreq s_ifr;
    memset(&s_ifr, 0, sizeof s_ifr);
    strncpy (s_ifr.ifr_name, net_if, sizeof(s_ifr.ifr_name));

    struct sockaddr_ll my_addr;
    memset(&my_addr, 0, sizeof(struct sockaddr_ll));
    my_addr.sll_family = AF_PACKET;
    my_addr.sll_protocol = htons(ETH_P_IP);

    //  Read/Poll is at block-level && timeouts
    int vers = TPACKET_V3;
    return
        TEST_IO(
            eth_socket = socket(
                AF_PACKET, SOCK_DGRAM, htons(ETH_P_IP)))  ?:
        /* Get index of interface */
        TEST_IO(
            ioctl(eth_socket, SIOCGIFINDEX, &s_ifr))  ?:
        DO(my_addr.sll_ifindex = s_ifr.ifr_ifindex)  ?:
        /* Set the UDP Packet filter */
        TEST_IO(setsockopt(
            eth_socket, SOL_SOCKET, SO_ATTACH_FILTER, &bpf, sizeof(bpf)))  ?:
        /* Set Version */
        TEST_IO(setsockopt(
            eth_socket, SOL_PACKET, PACKET_VERSION,
            &vers, sizeof(vers)))  ?:
        /* Set as zero copy socket */
        TEST_IO(setsockopt(
            eth_socket, SOL_PACKET, PACKET_RX_RING,
            &ring.req, sizeof(ring.req)))  ?:
        TEST_IO(bind(
            eth_socket, (struct sockaddr *)&my_addr,
            sizeof(struct sockaddr_ll)));
}


/* To make reading of individual BPMs more efficient (the usual usage) we
 * transpose frames into individual BPMs  */

// Number of lines to collect before transposing
#define BATCH 16

/* Transpose a block of lines into output */
static void transpose_batch(
    const struct fa_entry **line_batch, struct fa_entry *output,
    unsigned int batch_size, size_t num_cols)
{
    for (unsigned i = 0; i < fa_entry_count; i++)
        for (unsigned f = 0; f < batch_size; f++)
            output[(size_t)i * num_cols + f] = line_batch[f][i];
}


static struct udphdr *curr_packet = NULL;
static unsigned int curr_idx = 0;


static error__t decode_block(
    struct tpacket_block_desc *block, struct fa_row *fa_buffer,
    uint64_t *timestamp, unsigned int lines_wanted, unsigned int *lines_read)
{
    error__t error = ERROR_OK;

    struct tpacket3_hdr *pkt_hdr =
        (void *)((uint8_t *)block + block->hdr.bh1.offset_to_first_pkt);
    size_t packet_offset = pkt_hdr->tp_next_offset;

    struct udphdr *udp_packet;
    if (curr_idx)
        udp_packet = curr_packet;
    else
    {
        struct iphdr *ip_hdr = (void *)pkt_hdr + pkt_hdr->tp_net;
        udp_packet =
            (void *) ((uint8_t *)ip_hdr + (ptrdiff_t)ip_hdr->ihl*4);
    }

    const struct fa_entry *batch[BATCH];
    unsigned int batch_idx = 0;

    while(!interrupted && !error &&
        *lines_read < lines_wanted && curr_idx < block->hdr.bh1.num_pkts)
    {
        error = TEST_OK_(
            ntohs(udp_packet->len) - sizeof(*udp_packet) == NETWORK_PACKET_SIZE,
            "Malformed Packet");
        if (!error)
        {
            const struct network_packet *packet_payload =
                (void *)(udp_packet + 1);
            const struct fa_entry *packet_data = packet_payload->payload;
            batch[batch_idx++] = packet_data;
            if (batch_idx == BATCH)
            {
                transpose_batch(
                    batch, (void *)fa_buffer, batch_idx, lines_wanted);
                batch_idx = 0;
                fa_buffer = (void *)fa_buffer + BATCH * FA_ENTRY_SIZE;
            }
            *lines_read += 1;
            // Time for the next packet!
        }
        udp_packet = (void *) ((uint8_t *)udp_packet + packet_offset);

        curr_packet = udp_packet;
        curr_idx++;
    }
    curr_idx %= block->hdr.bh1.num_pkts;
    if (curr_idx == 0)
        curr_packet = NULL;
    // Transpose the remaining packets
    else
    {
        transpose_batch(
            batch, (void *)fa_buffer, batch_idx, lines_wanted);
        fa_buffer = (void *)fa_buffer + BATCH * FA_ENTRY_SIZE;
    }

    return error;
}


static error__t analyse_stats(void)
{
    return
        TEST_IO_(getsockopt(
            eth_socket, SOL_PACKET, PACKET_STATISTICS, &stats, &stats_len),
            "Failed to retrieve packet statistics")  ?:
        TEST_OK_(stats.tp_drops == 0,
            "%d Packets have been dropped since last read",
            stats.tp_drops);
}


/* ************************************************************************* */
/* Sniffer Methods */

static unsigned int curr_block = 0;
static volatile bool reader_active;

static error__t eth_sniffer_read(
    struct fa_row *fa_block, size_t fa_block_size, uint64_t *timestamp)
{
    error_report(analyse_stats());

    unsigned int lines_wanted =
        (unsigned int) fa_block_size / fa_entry_count / FA_ENTRY_SIZE;

    error__t error = ERROR_OK;
    reader_active = true;
    unsigned int lines_read = 0;
    while (!interrupted && !error && lines_read < lines_wanted)
    {
        struct tpacket_block_desc *bd = ring.rd[curr_block].iov_base;
        // Kernel signals the block is ready to be read
        if (__atomic_load_n(&bd->hdr.bh1.block_status, __ATOMIC_ACQUIRE) &
            TP_STATUS_USER)
        {
            error = decode_block(
                bd, fa_block, timestamp, lines_wanted, &lines_read);
            *timestamp = get_timestamp();
            // Must have read all lines inside of input read block. hand the
            // block back to the kernel for writing, move onto reading the next.
            if (curr_idx == 0)
            {
                // Give the current block back to the kernel
                __atomic_store_n(
                    &bd->hdr.bh1.block_status, TP_STATUS_KERNEL,
                    __ATOMIC_RELEASE);
                curr_block = (curr_block + 1) % ring.req.tp_block_nr;
            }
        }
        else
            error = TEST_IO(poll(&pfd, 1, 1));
    }
    reader_active = false;
    return error;
}


static error__t eth_sniffer_reset(void)
{
    return ERROR_OK;
}


static error__t eth_sniffer_status(struct fa_status *status)
{
    return ERROR_OK;
}


static error__t eth_sniffer_interrupt(void)
{
    interrupted = true;
    while (reader_active)
        ;
    return
        TEST_IO(
            munmap(ring.map,
                (size_t)ring.req.tp_block_size * ring.req.tp_block_nr))  ?:
        DO(free(ring.rd))  ?:
        TEST_IO(close(eth_socket));
}


static struct sniffer_context eth_sniffer = {
    .read = eth_sniffer_read,
    .reset = eth_sniffer_reset,
    .interrupt = eth_sniffer_interrupt,
    .status = eth_sniffer_status,
};

error__t initialise_ethernet(
    unsigned int _fa_entry_count, const char *interface,
    const struct sniffer_context **context)
{
    fa_entry_count = _fa_entry_count;
    return
        TEST_OK_(strlen(interface) < MAX_INTERFACE_LENGTH,
            "Network interface name is too long")  ?:
        TEST_OK(strncpy(net_if, interface, MAX_INTERFACE_LENGTH - 1))  ?:
        DO(init_ring())  ?:
        open_socket()  ?:
        map_io_buffers()  ?:
        DO(init_pollfd())  ?:
        DO(*context = &eth_sniffer)  ?:
        DO(log_message("Reading data from Ethernet Interface: %s", net_if));
}
