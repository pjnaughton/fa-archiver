/* Interface for data capture from Network interfaces.
 *
 * Gibabit refers to libera grouping packets.
 * UDP refers to fa_entry packets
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


#define NUM_WORDS 64
#define NUM_PACKETS 10
#define NUM_VALUES (NUM_WORDS*NUM_PACKETS)

typedef struct header {
    char data[6];
} header;

struct network_packet {
    header header;
    struct fa_entry payload[NUM_VALUES];
}__attribute__((packed));

#define NETWORK_PACKET_SIZE sizeof(struct network_packet)

#define PACKETS_PER_DATAGRAM (8192 / NETWORK_PACKET_SIZE)

void decode_packet(
    const struct network_packet *packet, struct fa_row *row, size_t frame_size);

/* Sniffer interface for gigabit ethernet. */
error__t initialise_network(
    unsigned int fa_entry_count,
    int port, const struct sniffer_context **context);
