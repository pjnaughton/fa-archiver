/* Filter mask routines.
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

/* Bit mask of BPM ids, array of bits. */


// I dont want this here. either in disk or packet_config
#define MAX_FA_FIELD_COUNT 2048


struct filter_mask
{
    uint8_t mask[MAX_FA_FIELD_COUNT/8];
};

static inline void copy_mask(
    struct filter_mask *dest, const struct filter_mask *src)
{
    memcpy(dest, src, sizeof(struct filter_mask));
}

static inline void set_mask_bit(struct filter_mask *mask, unsigned int bit)
{
    mask->mask[bit >> 3] |= (uint8_t) (1 << (bit & 7));
}

static inline bool __attribute_pure__ test_mask_bit(
    const struct filter_mask *mask, unsigned int bit)
{
    return !!(mask->mask[bit >> 3] & (1 << (bit & 7)));
}

/* Returns number of bits set in mask. */
unsigned int __attribute_pure__ count_mask_bits(
    const struct filter_mask *mask, unsigned int fa_entry_count);


#define RAW_MASK_BYTES  (MAX_FA_FIELD_COUNT / 4 + 2)

/* Formats string represetation of mask into buffer, which must be at least
 * RAW_MASK_BYTES bytes long.  Returns number of characters written. */
unsigned int format_raw_mask(
    const struct filter_mask *mask, unsigned int fa_entry_count, char *buffer);

/* Formats mask into buffer which must be at least RAW_MASK_BYTES bytes long
 * using either readable or raw format, depending on the optimum format.
 * Returns number of characters written. */
unsigned int format_mask(
    const struct filter_mask *mask, unsigned int fa_entry_count, char *buffer);

/* Formats mask in canonical form into the given string buffer. An error is
 *  returned if the buffer overflows. */
error__t format_readable_mask(
    const struct filter_mask *mask, unsigned int fa_entry_count,
    char *string, size_t length);

/* Attempts to parse string as a mask specification, consisting of a sequence
 * of comma separated numbers or ranges, where a range is a pair of numbers
 * separated by -.  In other words:
 *
 *  mask = id [ "-" id ] [ "," mask ]
 *
 * Prints error message and returns an error the if parsing fails or the mask is
 * empty. */
error__t parse_mask(
    const char **string, unsigned int fa_entry_count, struct filter_mask *mask);


/* Loads table of FA ids from given file.  Can be called with NULL file name, in
 * which case the table is initialised to empty. An error is returned if memory
 * allocation fails. */
error__t load_fa_ids(const char *filename, uint32_t fa_entry_count);

/* Sends list of FA ids and descriptions to the given output file. */
error__t write_fa_ids(
    struct buffered_file *output, const struct filter_mask *archive_mask);
error__t initialise_capture_mask(
    const char *packet_string, struct filter_mask *mask,
    unsigned int fa_entry_count, unsigned int fa_field_count);
unsigned int unmask_id(unsigned int id);
unsigned int total_masked_fields(void);
