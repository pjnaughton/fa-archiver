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
#include "buffered_file.h"

#include "layout.h"
#include "buffer.h"
#include "sniffer.h"
#include "transform.h"

#include "network.h"


/* This determines how much buffer space we put aside for gigabit ethernet
 * capture.  At up to 5128 bytes per message, a buffer count of 256 reserves
 * about 1MB of buffer which is fine. */
#define MESSAGE_COUNT    256
#define MAX_MESSAGE_SIZE    5128

/* Timeout while waiting for gigabit ethernet. */
#define TIMEOUT_SECS    0
#define TIMEOUT_USECS   100000          // 100 ms
#define TIMEOUT_NSECS   (1000 * TIMEOUT_USECS)


static uint16_t network_port;
static int network_socket;
static size_t input_line_size;

static uint8_t
    payload_buffer[MESSAGE_COUNT][MAX_MESSAGE_SIZE];
static struct mmsghdr mmsghdr[MESSAGE_COUNT];
static struct iovec iovec[MESSAGE_COUNT];

static bool interrupted;

static void prepare_network_buffers(void)
{
    for (int i = 0; i < MESSAGE_COUNT; i ++)
    {
        iovec[i] = (struct iovec) {
            .iov_base = payload_buffer[i],
            .iov_len = MAX_MESSAGE_SIZE,
        };
        mmsghdr[i] = (struct mmsghdr) {
            .msg_hdr = (struct msghdr) {
                .msg_iov = &iovec[i],
                .msg_iovlen = 1,
            },
        };
    }
}


static unsigned int decode_messages(
    struct mmsghdr message[], int num_msg, uint8_t *block,
    unsigned int num_cols, unsigned int column_offset)
{
    const uint8_t *batch[MESSAGE_COUNT];
    unsigned int valid = 0;

    for (int i = 0; i < num_msg; i ++)
    {
        if (!error_report(TEST_OK_(message[i].msg_len == input_line_size + 1032,
            "Malformed Packet. Received %u, Expected %zu",
            message[i].msg_len, input_line_size))
        )
            batch[valid++] = payload_buffer[i];
    }
    if (valid > 0)
        transpose_batch(batch, block, valid, column_offset);
    return valid;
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
    uint8_t *block, size_t block_size, uint64_t *timestamp)
{
    const unsigned int num_lines =
        (unsigned int) (block_size / input_line_size);
    unsigned int lines_done = 0;
    error__t error = ERROR_OK;

    while (!interrupted  &&  !error  &&  lines_done < num_lines)
    {
        unsigned int remaining = num_lines - lines_done;
        unsigned int to_read =
            remaining <= MESSAGE_COUNT ? remaining : MESSAGE_COUNT;
        struct timespec timeout = {
            .tv_sec = TIMEOUT_SECS,
            .tv_nsec = TIMEOUT_NSECS,
        };
        int lines_rx = 0;
        error = TEST_IO(lines_rx =
            recvmmsg(network_socket, mmsghdr, to_read, 0, &timeout));
        *timestamp = get_timestamp();

        if (!error)
            lines_done += decode_messages(
                mmsghdr, lines_rx, block, num_lines, lines_done);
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
    int port, size_t input_line_size_, const struct sniffer_context **context)
{
    input_line_size = input_line_size_;
    network_port = (uint16_t) port;
    interrupted = false;

    log_message("Data capturing from port %d", network_port);
    return
        DO(prepare_network_buffers())  ?:
        open_socket()  ?:
        DO(*context = &network_sniffer);
}
