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


struct fa_packet {
    size_t id;
    struct fa_entry data;
};

#define FA_PACKET_SIZE sizeof(struct fa_packet)

#define FA_PER_DATAGRAM (4096 / FA_PACKET_SIZE)

/* Sniffer interface for gigabit ethernet. */
error__t initialise_gigabit(
    unsigned int fa_entry_count, int port, const struct sniffer_context **context);

/* Sniffer interface for UDP */
error__t initialise_udp_sniffer(unsigned int fa_entry_count, const int port,
    const struct sniffer_context **context);
