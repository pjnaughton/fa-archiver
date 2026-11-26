#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <pthread.h>
#include <errno.h>

#include "common.h"
#include "error.h"
#include "parse.h"
#include "parse_indent.h"
#include "hashtable.h"
#include "buffered_file.h"

#include "mask.h"

#include "indexer.h"

#define MAX_INSTANCE_NAME_LENGTH 64
#define MAX_FIELD_NAME_LENGTH 32

struct fa_field {
    char *id;
    size_t size;  // bits
};


#define MAX_ENTRY_COUNT 16
#define MAX_ENTRY_NAME_LENGTH 32
#define MAX_FIELD_COUNT_PER_ENTRY 128

struct fa_entry {
    char *name;
    struct fa_field *fields;
    size_t field_count;
    size_t repeat_start;
};


/* Total number of fields found in the configuration file */
static unsigned int field_count;
/* Contains the size of each field in the configuration file */
static struct fa_field *fa_fields;
/* Contains the bit offset of each field in the configuration file */
static unsigned int *fa_field_offset_list;

static unsigned int entry_count = 0;
static struct fa_entry *fa_entries;

typedef error__t (*parse_func_t)(void *, const char**, struct indent_parser *);

struct config {
    const char *name;
    parse_func_t parse;
};


static error__t parse_iterations(
    void *context, const char **line, struct indent_parser *next_parser)
{
    struct fa_entry *entry = context;
    size_t start = entry->repeat_start;
    size_t length_to_repeat = entry->field_count - start;
    unsigned int iterations;
    error__t error =
        parse_uint(line, &iterations)  ?:
        TEST_OK_(
            start + iterations * length_to_repeat <= MAX_FIELD_COUNT_PER_ENTRY,
            "Invalid repeat count");
    if (error)
        return error;

    for (unsigned int i = 1; !error  &&  i < iterations; i++)
    {
        memcpy(&entry->fields[entry->field_count], &entry->fields[start],
            length_to_repeat * sizeof(struct fa_field));
        entry->field_count += length_to_repeat;
    }
    return error;
}


static error__t parse_field_size(
    void *context, const char **line, struct indent_parser *next_parser)
{
    struct fa_field *field = context;
    return parse_uint64(line, &field->size);
}


static error__t parse_field(
    void *context, const char **line, struct indent_parser *next_parser)
{
    struct fa_entry *entry = context;
    char field_name[MAX_FIELD_NAME_LENGTH];
    error__t error = parse_alphanum_name(line, field_name, sizeof(field_name));
    if (error)
        return error;

    // Check if a field is an embbeded entry, if so flatten the fields
    for (unsigned int i = 0;
        !error  &&  i + 1 < entry_count; i++)
    {
        struct fa_entry *seen  = &fa_entries[i];
        if (strcmp(field_name, seen->name) == 0)
        {
            error = TEST_OK_(
                entry->field_count + seen->field_count <=
                    MAX_FIELD_COUNT_PER_ENTRY, "Too many fields");
            if (!error)
            {
                entry->repeat_start = entry->field_count;
                memcpy(&entry->fields[entry->field_count], seen->fields,
                    seen->field_count * sizeof(struct fa_field));
                entry->field_count += seen->field_count;
                *next_parser = (struct indent_parser) {
                    .context = entry,
                    .parse_line = parse_iterations,
                };
            }
            return error;
        }
    }


    // Normal field
    char *name;
    error =
        TEST_OK_(entry->field_count < MAX_FIELD_COUNT_PER_ENTRY,
            "Too many fields")  ?:
        TEST_OK(name = strdup(field_name));

    if (!error)
    {
        struct fa_field *field = &entry->fields[entry->field_count++];
        *field = (struct fa_field) { .id = name };
        *next_parser = (struct indent_parser) {
            .context = field,
            .parse_line = parse_field_size,
        };
    }

    return error;
}


static error__t parse_entry(
    void *context, const char **line, struct indent_parser *next_parser)
{
    char entry_name[MAX_ENTRY_NAME_LENGTH];
    char *name;
    error__t error = parse_name(line, entry_name, sizeof(entry_name))  ?:
        TEST_OK_(entry_count < MAX_ENTRY_COUNT, "Too many entries") ?:
        TEST_OK(name = strdup(entry_name));
    if (!error)
    {
        struct fa_entry *entry = &fa_entries[entry_count++];
        *entry = (struct fa_entry) {
                .name = name,
                .fields = calloc(
                    MAX_FIELD_COUNT_PER_ENTRY, sizeof(struct fa_field)),
        };
        *next_parser = (struct indent_parser) {
            .context = entry,
            .parse_line = parse_field,
        };
    }
    return error;
}

/* ************************************************************************* */
/* Packet Section */


static error__t append_field(
    const char *name, const struct fa_field *generic)
{
    struct fa_field *new_list;
    error__t error = TEST_OK_(new_list = realloc(
        fa_fields, (field_count + 1) * sizeof(struct fa_field)),
        "Unable to grow field list");
    if (error)
        return error;
    fa_fields = new_list;

    char *id;
    error = TEST_OK_(
        asprintf(&id, "%s-%s", name, generic->id) >= 0,
        "Unable to allocate field id");
    if (!error)
        fa_fields[field_count++] = (struct fa_field) {
            .id = id,
            .size = generic->size,
        };
    return error;
}


// Flattern the entry ito its subsequent fields
static error__t parse_subpacket(
    void *context, const char **line, struct indent_parser *next_parser)
{
    const struct fa_entry *entry = context;
    char instance_name[MAX_INSTANCE_NAME_LENGTH];
    error__t error = parse_alphanum_name(
        line, instance_name, sizeof(instance_name));

    for (size_t i = 0; !error  &&  i < entry->field_count; i++)
        error = append_field(instance_name, &entry->fields[i]);
    return error;
}


static error__t parse_packet(
    void *context, const char **line, struct indent_parser *next_parser)
{
    char entry_type[MAX_ENTRY_NAME_LENGTH];
    char *type;
    error__t error = parse_name(line, entry_type, sizeof(entry_type))  ?:
        TEST_OK(type = strdup(entry_type));

    for (unsigned int i = 0; !error  &&  i < entry_count; i++)
    {
        struct fa_entry *entry = &fa_entries[i];
        if (strcmp(type, entry->name) == 0)
        {
            *next_parser = (struct indent_parser) {
                .context = entry,
                .parse_line = parse_subpacket,
            };
            return error;
        }
    }

    return error;
}

struct config section_config[] = {
    { "ENTRIES", parse_entry },
    { "PACKET" , parse_packet }
};

static error__t parse_section(
    void *context, const char **line, struct indent_parser *next_parser)
{
    char section_name[32];
    error__t error = parse_name(line, section_name, sizeof(section_name));

    for (unsigned int i = 0; !error && i < ARRAY_SIZE(section_config); i++)
    {
        if (strncmp(section_name,
            section_config[i].name, strlen(section_config[i].name)) == 0)
        {
            *next_parser = (struct indent_parser) {
                .parse_line = section_config[i].parse
            };
            return ERROR_OK;
        }
    }
    return error  ?:  FAIL_("Unknown section type (%s)", section_name);
}

/* ************************************************************************* */

// Uses the mask to find the offset for each entry
error__t initialise_offset_list(void)
{
    error__t error = TEST_OK(fa_field_offset_list =
        calloc(total_masked_fields(), sizeof(unsigned int)));
    unsigned int sum = 0;
    for (unsigned int i = 0; !error  &&  i < total_masked_fields(); i++)
    {
        sum += fa_fields[unmask_id(i)].size;
        fa_field_offset_list[i] = sum;
    }

    for (unsigned int i = 0; !error  &&  i < total_masked_fields(); i++)
    {
        log_message("Offset: %u", fa_field_offset_list[i]);
    }
    return error;
}


error__t initialise_field_list(const char *config_file)
{
    fa_entries = malloc(MAX_ENTRY_COUNT * sizeof(struct fa_entry));
    struct indent_parser parser = {
      .parse_line = parse_section,
    };

    error__t error =
        parse_indented_file(config_file, &parser);
    for (unsigned int i = 0; i < field_count; i++)
    {
        struct fa_field field = fa_fields[i];
        log_message("Name: %s, Size: %zu", field.id, field.size);
    }

    return error;
}


// Returns total amount of fields
unsigned int get_field_count(void)
{
    return field_count;
}

// Returns the size of the field at id in bytes, returns 0 for out of bounds
size_t get_field_size(unsigned int id)
{
    return (id > field_count)  ?  0  : fa_fields[id].size;
}


// Returns the size of the input defined in the configuration file
size_t get_input_line_size(void)
{
    size_t sum = 0;
    for (unsigned int id = 0; id < field_count; id++)
        sum += get_field_size(id);

    return sum;
}


// Returns the offset of field at masked_id in bytes, returns -1 for out of bounds.
// masked_id of -1 returns the total size of the masked field array.
ssize_t get_field_offset(int masked_id)
{
    unsigned int output_fa_count = total_masked_fields();
    if (masked_id < -1 || masked_id >= (int) output_fa_count)
        return -1;
    if (masked_id == -1)
        return (ssize_t) fa_field_offset_list[output_fa_count - 1];
    else
        return (ssize_t) fa_field_offset_list[masked_id];
}

error__t write_fa_ids(
    struct buffered_file *output, const struct filter_mask *archive_mask)
{
    return ERROR_OK;
}
