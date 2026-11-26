/* Interface for data capture from a network interface.
 *
 * Copyright (c) 2011 Eugene Tan, Australian Synchrotron,
 *      Michael Abbott, Diamond Light Source Ltd.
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

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <unistd.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>

#include "common.h"
#include "error.h"

#include "indexer.h"
#include "buffer.h"
#include "sniffer.h"

#include "network.h"


/* This determines how much buffer space we put aside for gigabit ethernet
 * capture.  At up to 5128 bytes per message, a buffer count of 256 reserves
 * about 1MB of buffer which is fine. */
#define MESSAGE_COUNT    256

/* Timeout while waiting for gigabit ethernet. */
#define TIMEOUT_SECS    0
#define TIMEOUT_USECS   100000          // 100 ms
#define TIMEOUT_NSECS   (1000 * TIMEOUT_USECS)


static uint16_t network_port;
static int network_socket;

static uint8_t *
    payload_buffer[MESSAGE_COUNT];
static struct mmsghdr mmsghdr[MESSAGE_COUNT];
static struct iovec iovec[MESSAGE_COUNT];

static bool interrupted;

/* In preparation for using recvmmsg we need to prepare a mmsghdr array together
 * with the associated buffers. */
static void prepare_network_buffers(void)
{
    for (int i = 0; i < MESSAGE_COUNT; i ++)
    {
        mmsghdr[i] = (struct mmsghdr) {
            .msg_hdr = (struct msghdr) {
                .msg_iov = &iovec[i],
                .msg_iovlen = 1,
            },
        };
        iovec[i] = (struct iovec) {
            .iov_base = &payload_buffer[i],
            .iov_len = sizeof(payload_buffer[i]),
        };
    }
}

static void decode_packet(
    uint8_t **packet, input_row_t *row, size_t line_size)
{
    memset(row, 0, line_size);
    memcpy(row, packet, line_size);
}


static void decode_messages(
    struct mmsghdr message[], int num_msg, input_block_t *block)
{
    for (size_t i = 0; i < (size_t) num_msg; i ++)
    {
        const size_t msg_len = message[i].msg_len;
        decode_packet(&payload_buffer[i], block + (i * msg_len), msg_len);
    }
}


static error__t open_socket(void)
{
    struct sockaddr_in skaddr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_ANY),
        .sin_port = htons(network_port),
    };
    struct timeval rx_timeout = {
        .tv_sec = TIMEOUT_SECS,
        .tv_usec = TIMEOUT_USECS,
    };
    return
        TEST_IO(network_socket = socket(PF_INET, SOCK_DGRAM, 0))  ?:
        TEST_IO(setsockopt(
            network_socket, SOL_SOCKET, SO_RCVTIMEO,
            &rx_timeout, sizeof(rx_timeout)))  ?:
        TEST_IO(bind(
            network_socket, (struct sockaddr *) &skaddr, sizeof(skaddr)));
}


static error__t read_network_block(
    input_block_t *block, size_t block_size, uint64_t *timestamp)
{
    error__t error = ERROR_OK;
    unsigned int num_lines = (unsigned int) (block_size / get_input_line_size());
    while (!interrupted && !error  &&  num_lines > 0)
    {
        unsigned int to_read = num_lines <= MESSAGE_COUNT ? num_lines : MESSAGE_COUNT;
        struct timespec timeout = {
            .tv_sec = TIMEOUT_SECS,
            .tv_nsec = TIMEOUT_NSECS,
        };
        int lines_rx = 0;
        error = TEST_IO(lines_rx =
            recvmmsg(network_socket, mmsghdr, to_read, 0, &timeout));
        *timestamp = get_timestamp();

        if (!error)
        {
            decode_messages(mmsghdr, lines_rx, block);
            num_lines -= (unsigned int) lines_rx;
            block = (void *) block + (size_t) lines_rx;
        }
    }
    return error;
}


static error__t reset_network(void)
{
    return
        TEST_IO(close(network_socket))  ?:
        open_socket();
}


static error__t read_network_status(struct io_status *status)
{
    errno = 0;
    return FAIL_("Read status not suppported for network connections");
}


static error__t interrupt_network(void)
{
    errno = 0;
    interrupted = true;
    return FAIL_("Interrupt not suppported for network connections");
}


static const struct sniffer_context network_sniffer = {
    .reset = reset_network,
    .read = read_network_block,
    .status = read_network_status,
    .interrupt = interrupt_network,
};


error__t initialise_network(
    int port, const struct sniffer_context **context)
{
    network_port = (uint16_t) port;
    interrupted = false;

    log_message("Data capturing from port %d", network_port);
    return
        DO(prepare_network_buffers()),
        open_socket()  ?:
        DO(*context = &network_sniffer);
}
