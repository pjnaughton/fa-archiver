/* Interface to sniffer capture routines.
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

/* Abstraction of sniffer device interface so we can implement debug or
 * alternate versions of the sniffer. */

struct io_status {
    uint32_t status;                // Hardware link status
    uint32_t partner;               // Associated link partner
    uint32_t last_interrupt;        // Status word from last interrupt
    uint32_t frame_errors;          // Hardware counts of communication errors
    uint32_t soft_errors;           //  accumulated since hardware initialised
    uint32_t hard_errors;
    uint8_t running;                // True if connection currently active
    uint8_t overrun;                // True if a buffer overrun occurred
} __attribute__((packed));

struct sniffer_context
{
    error__t (*reset)(void);
    error__t (*read)(uint8_t *input_block, size_t block_size, uint64_t *timestamp);
    error__t (*status)(struct io_status *status);
    error__t (*interrupt)(void);
};

error__t initialise_sniffer_device(
    const char *device_name, unsigned int fa_entry_count,
    const struct sniffer_context **context);
error__t initialise_empty_sniffer(const struct sniffer_context **context);

struct buffer;
void configure_sniffer(
    struct buffer *buffer, const struct sniffer_context *sniffer_context);
error__t start_sniffer(bool boost_priority);

error__t get_sniffer_status(struct io_status *status);
error__t interrupt_sniffer(void);

void terminate_sniffer(void);
