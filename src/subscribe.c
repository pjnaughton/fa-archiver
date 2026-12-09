/* Subscription to live FA data stream
 *
 * Copyright (c) 2012 Michael Abbott, Diamond Light Source Ltd.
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

#include <stdbool.h>
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <string.h>

#include "common.h"
#include "error.h"
#include "buffered_file.h"
#include "parse.h"

#include "mask.h"
#include "buffer.h"
#include "socket_server.h"
#include "reader.h"
#include "layout.h"
#include "disk.h"
#include "transform.h"
#include "decimate.h"

#include "subscribe.h"


/* Block buffer for full resolution FA data. */
static struct buffer *fa_block_buffer;
/* Block buffer for decimated FA data. */
static struct buffer *decimated_buffer;


#define WRITE_BUFFER_SIZE       (1 << 16)



/* Same options as for reader. */
enum send_timestamp {
    SEND_NOTHING = 0,               // Don't send timestamp with data
    SEND_BASIC,                     // Send timestamp at start of data
    SEND_EXTENDED                   // Send timestamp with each data block
};

/* Result of parsing a subscribe command. */
struct subscribe_parse {
    struct filter_mask mask;        // List of FA ids to be subscribed
    enum send_timestamp send_timestamp; // Timestamp options
    bool want_t0;                   // Set if T0 should be sent
    bool uncork;                    // Set if stream should be uncorked
    bool decimated;                 // Source of data (FA or decimated)
};


struct iter_mask {
    unsigned int count;
    unsigned int row_size[MAX_FA_FIELD_COUNT];        // bytes per sample
    size_t row_offset[MAX_FA_FIELD_COUNT];        // row start in the input block
};


static size_t mask_to_input(
    const struct filter_mask *mask, const struct input_layout *in,
    struct iter_mask *iter)
{
    size_t total = 0;
    unsigned int n = 0;
    for (unsigned int i = 0; i < in->layout.field_count; i ++)
    {
        if (test_mask_bit(mask, i))
        {
            struct input_id id = { i };
            iter->row_offset[n] = input_row(in, id);
            iter->row_size[n]   = (unsigned int)
                (input_size(in, id) * in->layout.columns);
            total += iter->row_size[n];
            n += 1;
        }
    }
    iter->count = n;
    return total;
}


static void copy_rows(
    uint8_t *output, const uint8_t *block, const struct iter_mask *iter)
{
    for (unsigned int i = 0; i < iter->count; i ++)
    {
        memcpy(output, block + iter->row_offset[i], iter->row_size[i]);
        output += iter->row_size[i];
    }
}

static error__t parse_options(
    const char **string, struct subscribe_parse *parse)
{
    parse->send_timestamp =
        read_char(string, 'T') ?    //        "TE"          "T"             ""
            read_char(string, 'E') ? SEND_EXTENDED : SEND_BASIC : SEND_NOTHING;
    parse->want_t0   = read_char(string, 'Z');
    parse->uncork    = read_char(string, 'U');
    parse->decimated = read_char(string, 'D');
    return
        TEST_OK_(!parse->decimated  ||  decimated_buffer != NULL,
            "Decimated data not available");
}

/* A subscribe request is a filter mask followed by options:
 *
 *  subscription = "S" filter-mask options
 *  options = [ "T" [ "E" ]] [ "Z" ] [ "U" ] [ "D" ]
 *
 * The options have the following meanings:
 *
 *  T   Start subscription stream with timestamp
 *  TE  Send extended timestamps
 *  Z   Start subscription stream with t0
 *  U   Uncork data stream
 *  D   Want decimated data stream
 *
 * If TZ is specified then the timestamp is sent first before T0.
 * If TEZ is specified then T0 is sent with each timestamp. */
static error__t parse_subscription(
    const char **string, unsigned int fa_entry_count,
    struct subscribe_parse *parse)
{
    return
        parse_char(string, 'S')  ?:
        parse_mask(string, fa_entry_count, &parse->mask)  ?:
        parse_options(string, parse);
}


/* Sends header according to selected options.  The transmitted data optionally
 * begins with the timestamp and T0 values, in that order, if requested. */
static error__t send_header(
    struct buffered_file *file, struct subscribe_parse *parse,
    size_t block_size, uint64_t timestamp, const uint32_t *id0)
{
    if (parse->send_timestamp == SEND_EXTENDED)
    {
        struct extended_timestamp_header header = {
            .block_size = (uint32_t) block_size,
            .offset = 0 };
        return TEST_OK(bf_write_block(file, &header, sizeof(header)));
    }
    else
        return
            IF(parse->send_timestamp == SEND_BASIC,
                TEST_OK(bf_write_block(file, &timestamp, sizeof(uint64_t))))  ?:
            IF(parse->want_t0,
                TEST_OK(bf_write_block(file, id0, sizeof(uint32_t))));
}


static error__t send_extended_timestamp(
    struct buffered_file *file, bool want_t0, bool decimated,
    size_t block_size, uint64_t timestamp, uint32_t id0)
{
    const struct disk_header *header = get_header();

    /* Compute an estimate of the duration of this block. */
    unsigned int decimation = decimated ? get_decimation_factor() : 1;
    uint32_t duration = (uint32_t) (
        block_size * decimation * header->last_duration /
        header->major_sample_count);
    timestamp -= duration;      // timestamp is after *last* point

#define TS_ERROR "Unable to write timestamp block"
    if (want_t0)
    {
        struct extended_timestamp_id0 extended_timestamp = {
            .timestamp = timestamp,
            .duration = duration,
            .id_zero = id0 };
        return TEST_OK_(bf_write_block(
            file, &extended_timestamp, sizeof(extended_timestamp)), TS_ERROR);
    }
    else
    {
        struct extended_timestamp extended_timestamp = {
            .timestamp = timestamp,
            .duration = duration };
        return TEST_OK_(bf_write_block(
            file, &extended_timestamp, sizeof(extended_timestamp)), TS_ERROR);
    }
}




/* Sends data for subscription until something fails, typically either the data
 * source is interrupted or the client disconnects. */
static error__t send_subscription(
    struct buffered_file *file, char *client_name, struct reader_state *reader,
    struct subscribe_parse *parse, const struct input_layout *input_layout,
    const void *block, uint64_t timestamp)
{
    unsigned int block_size = (unsigned int) input_layout->layout.columns;

    struct iter_mask iter;
    size_t buffer_size = mask_to_input(&parse->mask, input_layout, &iter);
    ASSERT_OK(reader_block_size(reader) == input_layout->layout.block_size);

    error__t error =
        send_header(file, parse, block_size, timestamp, block)  ?:
        IF(parse->uncork, set_socket_cork(client_name, false));

    while (!error)
    {
        char buffer[buffer_size];
        copy_rows((uint8_t *) buffer, block, &iter);
        uint32_t id0 = *(const uint32_t *) block;

        error =
            /* See if the data is clean, or if we've underrun. */
            TEST_OK_(release_read_block(reader),
                "Write underrun to client")  ?:
            /* Write the data if it's clean. */
            IF(parse->send_timestamp == SEND_EXTENDED,
                send_extended_timestamp(
                    file, parse->want_t0, parse->decimated,
                    block_size, timestamp, id0))  ?:
            TEST_OK_(bf_write_string(file, buffer, buffer_size),
                "Unable to write frame")  ?:
            /* Get the next block. */
            TEST_OK_(
                block = get_read_block(reader, &timestamp),
                "Gap in subscribed data");
    }
    return error;
}


/* A subscription is a command of the form S<mask> where <mask> is a mask
 * specification as described in mask.h.  The default mask is empty. */
error__t process_subscribe(
    struct buffered_file *file, char *client_name, const char *buf)
{
    unsigned int fa_entry_count = get_header()->fa_field_count;

    /* Parse the incoming request. */
    struct subscribe_parse parse;
    error__t error =
        ERROR_EXTEND(parse_subscription(&buf, fa_entry_count, &parse),
            "Subscription");

    if (error)
        return error;

    /* See if we can start the subscription, report the final status to the
     * caller. */
    struct reader_state *reader = open_reader(
        parse.decimated ? decimated_buffer : fa_block_buffer, false);
    uint64_t timestamp;
    const void *block = get_read_block(reader, &timestamp);
    error =
        TEST_OK_(block, "No data currently available")  ?:
        send_subscription(
            file, client_name, reader, &parse,
            &get_layouts()->input_layout, block, timestamp);

    close_reader(reader);
    return error;
}


void initialise_subscribe(struct buffer *fa_buffer, struct buffer *decimated)
{
    fa_block_buffer = fa_buffer;
    decimated_buffer = decimated;
}
