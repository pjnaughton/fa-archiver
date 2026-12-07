/* Writes buffer to disk.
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

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <string.h>
#include <time.h>

#include "common.h"
#include "error.h"
#include "buffered_file.h"

#include "buffer.h"
#include "packet_config.h"
#include "mask.h"
#include "disk.h"
#include "transform.h"
#include "locking.h"

#include "disk_writer.h"



/* Used to terminate threads. */
static bool writer_running = true;

/* File handle for writing to disk. */
static int disk_fd;


static size_t page_size;
static size_t output_field_count;

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */
/* Disk header and in-ram data.                                              */

/* Memory mapped pointers to in memory data stored on disk. */
static struct disk_header *header;      // Disk header with basic parameters
static struct data_index *data_index;   // Index of blocks
static struct decimated_data *dd_data;  // Double decimated data

struct decimated_data **mlock_array;


/* Opens and locks the archive for direct IO and maps the three in memory
 * regions directly into memory.  Returns the configured input block size and
 * number of FA ids per capture frame. */
error__t initialise_disk_writer(
    const char *out_file, uint32_t *input_block_size, unsigned int events_fa_id,
    struct fa_field **fa_field_list, unsigned int *fa_field_count)
{
    uint64_t disk_size;
    page_size = (size_t) sysconf(_SC_PAGESIZE);
    error__t error =
        TEST_IO_(
            /* I am told, eg http://lkml.org/lkml/2007/1/10/233, see also
             * http://kerneltrap.org/node/7563, to use madvise() and
             * posix_fadvise() instead of O_DIRECT.  However I'm not persuaded,
             * the pattern of access in this application is specialised enough
             * that I think O_DIRECT is appropriate. */
            disk_fd = open(out_file, O_RDWR | O_DIRECT | O_LARGEFILE),
            "Unable to open archive file \"%s\"", out_file)  ?:
        lock_archive(disk_fd)  ?:
        TEST_IO(
            header = mmap(NULL, DISK_HEADER_SIZE,
                PROT_READ | PROT_WRITE, MAP_SHARED, disk_fd, 0))  ?:
        get_filesize(disk_fd, &disk_size)  ?:
        validate_header(header, disk_size);


    if (error)
        return error;

    *input_block_size = header->input_block_size;
    const char *packet_string = header->packet_string;
    unsigned int fa_entry_count = 0;
    return
        parse_formatted_packet(&packet_string,
            fa_field_list, fa_field_count, &fa_entry_count)  ?:
        TEST_IO(data_index = mmap(NULL, (size_t) header->index_data_size,
            PROT_READ | PROT_WRITE, MAP_SHARED, disk_fd,
            (off_t) header->index_data_start))  ?:
        TEST_IO(dd_data = mmap(NULL, (size_t) header->dd_data_size,
            PROT_READ | PROT_WRITE, MAP_SHARED, disk_fd,
            (off_t) header->dd_data_start))  ?:
        DO(initialise_transform(
            header, data_index, dd_data, events_fa_id,
            *fa_field_list, *fa_field_count, fa_entry_count));
}

static void close_disk(void)
{
    ASSERT_IO(msync(dd_data, (size_t) header->dd_data_size, MS_ASYNC));
    ASSERT_IO(msync(data_index, (size_t) header->index_data_size, MS_ASYNC));
    ASSERT_IO(msync(header, DISK_HEADER_SIZE, MS_ASYNC));
    ASSERT_IO(munmap(dd_data, (size_t) header->dd_data_size));
    ASSERT_IO(munmap(data_index, (size_t) header->index_data_size));
    ASSERT_IO(munmap(header, DISK_HEADER_SIZE));
    ASSERT_IO(close(disk_fd));
}



/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */
/* Disk writing and read permission thread. */

/* This thread manages writing of blocks to the disk.  Requests for reads are
 * interlocked with this thread so that reading is blocked while a write is
 * currently in progress. */

static pthread_mutex_t writer_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t writer_signal = PTHREAD_COND_INITIALIZER;

/* Current write request. */
static bool writing_active = false;
static off64_t writing_offset;
static void *writing_block;
static size_t writing_length;


/* Ensures entire block is written even if interrupted. */
static error__t do_write(int file, void *buffer, size_t length, off64_t offset)
{
    error__t error = ERROR_OK;
    while (length > 0  && !error)
    {
        ssize_t tx;
        error =
            TEST_OK(tx = pwrite(file, buffer, length, offset))  ?:
            DO(length -= (size_t) tx; buffer += (size_t) tx);
    }
    return error;
}

static void *writer_thread(void *context)
{
    error__t error = ERROR_OK;
    while (!error  &&  writer_running)
    {
        WITH_MUTEX(writer_mutex)
        {
            while (writer_running  &&  !writing_active)
                WAIT(writer_mutex, writer_signal);
        }

        error =
            TEST_OK(writing_active)  ?:
            do_write(disk_fd, writing_block, writing_length, writing_offset);

        WITH_MUTEX(writer_mutex)
        {
            writing_active = false;
            BROADCAST(writer_signal);
        }
    }
    return NULL;
}

static void stop_writer_thread(void)
{
    WITH_MUTEX(writer_mutex)
    {
        writer_running = false;
        BROADCAST(writer_signal);
    }
}

void schedule_write(off64_t offset, void *block, size_t length)
{
    WITH_MUTEX(writer_mutex)
    {
        while (writing_active)
            WAIT(writer_mutex, writer_signal);
        writing_offset = offset;
        writing_block = block;
        writing_length = length;
        writing_active = true;
        BROADCAST(writer_signal);
    }
}

void request_read(void)
{
    WITH_MUTEX(writer_mutex)
    {
        while (writing_active)
            WAIT(writer_mutex, writer_signal);
    }
}

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */
/* Double Decimated Data Thread */

static pthread_mutex_t dd_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t dd_signal = PTHREAD_COND_INITIALIZER;
static atomic_bool dd_running = true;
static bool dd_mlocked = false;



enum dd_command {
    DD_LOCK,     // To signal to lock the memory locations
    DD_PROCESS  // To signal the thread to process data
};


#define MAX_QUEUE_SIZE 4096


struct node {
    enum dd_command command;
    off64_t dd_offset;
    struct decimated_data data;

    struct decimated_data **addrs;
    struct node *next;
};


struct queue {
    unsigned int count;
    struct node *back;
    struct node *front;
};


struct queue dd_queue = {
    .count = 0
};


static error__t add_to_queue(struct node in_node)
{
    struct node *new_node;
    error__t error =
        TEST_OK_(dd_queue.count < MAX_QUEUE_SIZE, "Queue is full")  ?:
        TEST_IO(new_node = malloc(sizeof(struct node)));
    if (error)
        return error;

    *new_node = in_node;
    new_node->next = NULL;

    if (dd_queue.count == 0)
    {
        dd_queue.back  = new_node;
        dd_queue.front = dd_queue.back;
    }
    else
    {
        dd_queue.back->next = new_node;
        dd_queue.back = new_node;
    }

    dd_queue.count++;
    return error;
}


static error__t pop_queue(struct node *node)
{
    error__t error = TEST_OK_(dd_queue.count > 0, "Queue is empty");
    if (error)
        return error;
    else
    {
        struct node *front = dd_queue.front;
        memcpy(node, front, sizeof(struct node));
        dd_queue.front = dd_queue.front->next;
        dd_queue.count--;
        free(front);
        return ERROR_OK;
    }
}



static void do_ddlock_command(struct node *node)
{
    struct decimated_data **lock_addrs = node->addrs;

    // For now dont worry about overlap just unlock and relock all the array
    for (unsigned int i = 0; i < output_field_count; i++)
        error_report(
            IF(dd_mlocked,
                TEST_IO(munlock(mlock_array[i], DECIMATED_DATA_SIZE))
            )  ?:
            TEST_IO(mlock(lock_addrs[i], DECIMATED_DATA_SIZE)));

    memmove(mlock_array,
        lock_addrs, output_field_count * sizeof(struct decimated_data *));
    free(lock_addrs);
    dd_mlocked = true;
}


static void do_ddprocess_command(struct node *node)
{
    struct decimated_data *dd_area = dd_data + node->dd_offset;

    error_report(TEST_OK_(memcpy(dd_area, &node->data, DECIMATED_DATA_SIZE),
        "Failed to write double decimated data"));
}



void schedule_dd_write(const off64_t offset, const struct decimated_data data)
{
    struct node node = (struct node) {
        .command = DD_PROCESS,
        .dd_offset = offset,
        .data = data
    };

    WITH_MUTEX(dd_mutex)
    {
        if (error_report(ERROR_EXTEND(add_to_queue(node),
            "Setting current DD data to 0")))
        {
            node.data = (struct decimated_data) {};
            do_ddprocess_command(&node);
        }
        BROADCAST(dd_signal);
    }
}


/* This is called at the start of a round of block processing to give the system
 * notice to ensure that all the pages required for writing double decimation
 * values are in memory.  This should be called after dd_offset has been
 * advanced. */
void schedule_dd_mlock(unsigned int offset, off64_t stride)
{
    struct decimated_data **lock_addrs;
    error__t error = TEST_OK(lock_addrs =
        calloc(output_field_count, sizeof(struct decimated_data *)));
    if (error_report(error))
        return;

    for (unsigned int i = 0; i < output_field_count; i++)
        lock_addrs[i] = dd_data + offset + i * stride;

    struct node node = (struct node) {
        .command = DD_LOCK,
        .addrs = lock_addrs
    };

    WITH_MUTEX(dd_mutex)
    {
        if (error_report(add_to_queue(node)))
            free(lock_addrs);
        BROADCAST(dd_signal);
    }
}


static void *dd_thread(void *context)
{
    while (dd_running)
    {
        struct node curr_node;
        WITH_MUTEX(dd_mutex)
        {
            while (dd_running &&
                dd_queue.count == 0)
                WAIT(dd_mutex, dd_signal);

            if (dd_running)
                error_report(pop_queue(&curr_node));
        }

        if (!dd_running)
            break;

        switch (curr_node.command)
        {
            case DD_LOCK:     do_ddlock_command(&curr_node); break;
            case DD_PROCESS:  do_ddprocess_command(&curr_node); break;
        }
    }

    // Purge the queue
    WITH_MUTEX(dd_mutex)
    {
        while (dd_queue.count > 0)
        {
            struct node curr_node;
            pop_queue(&curr_node);

            if (curr_node.command == DD_LOCK)
                free(curr_node.addrs);
        }
    }

    return NULL;
}

static void stop_dd_thread(void)
{
    WITH_MUTEX(dd_mutex)
    {
        dd_running = false;
        BROADCAST(dd_signal);
    }
}

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */
/* Data processing thread. */

static struct reader_state *reader;
static volatile bool transform_enabled = true;


static void *transform_thread(void *context)
{
    while (writer_running)
    {
        uint64_t timestamp;
        const void *block = get_read_block(reader, &timestamp);
        process_block(transform_enabled ? block : NULL, timestamp);
        if (block)
            IGNORE(TEST_OK(release_read_block(reader)));
    }
    return NULL;
}


void enable_disk_writer(bool enabled)
{
    transform_enabled = enabled;
}

bool disk_writer_enabled(void)
{
    return transform_enabled;
}


/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */
/* Disk writing initialisation and startup.                                  */

static pthread_t transform_id;
static pthread_t writer_id;
static pthread_t dd_id;

error__t start_disk_writer(struct buffer *input_buffer)
{
    reader = open_reader(input_buffer, true);
    return
        TEST_PTHREAD(pthread_create(&writer_id, NULL, writer_thread, NULL))  ?:
        TEST_PTHREAD(pthread_create(&dd_id, NULL, dd_thread, NULL))  ?:
        TEST_PTHREAD(
            pthread_create(&transform_id, NULL, transform_thread, NULL));
}


void terminate_disk_writer(void)
{
    log_message("Waiting for writer");
    stop_writer_thread();
    stop_dd_thread();
    interrupt_reader(reader);
    ASSERT_PTHREAD(pthread_join(transform_id, NULL));
    ASSERT_PTHREAD(pthread_join(writer_id, NULL));
    ASSERT_PTHREAD(pthread_join(dd_id, NULL));
    close_reader(reader);
    close_disk();

    log_message("Disk writer done");
}
