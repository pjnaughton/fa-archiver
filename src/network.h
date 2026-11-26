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

 #include "stdint.h"

typedef struct {
    uint8_t l;
    uint8_t m;
    uint8_t h;
} u24;


struct ebpm_packet {
    u24 x;
    u24 y;
    u24 s;
    int8_t  pshift : 4;
    u24 q;
    int16_t pa;
    int16_t pb;
    int16_t pc;
    int16_t pd;
} __attribute__((packed));


struct xbpm_packet {
    u24 x;
    u24 y;
    u24 s;
    u24 q;
} __attribute__((packed));


struct corrector_data {
    u24 sp0;
    u24 sp1;
    u24 sp2;
    u24 sp3;
} __attribute__((packed));


struct frc_packet {
    struct corrector_data frc[10];
} __attribute__((packed));



#define MAX_PACKET_SIZE 9000

/* Sniffer interface for gigabit ethernet. */
error__t initialise_network(
    int port, const struct sniffer_context **context);
