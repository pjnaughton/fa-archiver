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

#include "packet_config.h"


#define MAX_INSTANCE_NAME_LENGTH 64
#define MAX_FIELD_NAME_LENGTH 32


#define MAX_ENTRY_COUNT 16
#define MAX_ENTRY_NAME_LENGTH 32
#define MAX_FIELD_COUNT_PER_ENTRY 128


struct fa_entry {
    char *name;
    struct fa_field *fields;
    unsigned int field_count;
    unsigned int repeat_start;
};


static const char field_delimeter = ',';
static const char id_delimeter = '-';
static const char end_entry_field_delimeter = ']';
static const char start_entry_field_delimeter = '[';

static unsigned int entry_count = 0;
static unsigned int packet_entry_count = 0;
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
    unsigned int start = entry->repeat_start;
    unsigned int length_to_repeat = entry->field_count - start;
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
    return parse_uint(line, &field->size);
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


#define MAX_PACKET_STRING_LENGTH (size_t) (16 * 1024)

// The packet will have the following description:
// id1-[field1_id-field1_size, field2_id-field2_size] id2-[.....]
char formatted_packet[MAX_PACKET_STRING_LENGTH];
char *pFormatted_packet = formatted_packet;
size_t remaining_size = MAX_PACKET_STRING_LENGTH;


// Flattern the entry into its subsequent fields
static error__t parse_subpacket(
    void *context, const char **line, struct indent_parser *next_parser)
{
    const struct fa_entry *entry = context;
    char instance_name[MAX_INSTANCE_NAME_LENGTH];
    error__t error = parse_alphanum_name(
        line, instance_name, sizeof(instance_name))  ?:
        format_string(
            &pFormatted_packet, &remaining_size, "%s%c%c",
            instance_name, id_delimeter, start_entry_field_delimeter);


    for (size_t i = 0; !error  &&  i < entry->field_count; i++)
    {
        struct fa_field field = entry->fields[i];
        error = format_string(&pFormatted_packet, &remaining_size,
            "%s%c%u%c", field.id, id_delimeter,field.size, field_delimeter);
    }

    if (!error)
        error = format_string(&pFormatted_packet, &remaining_size, "%c ",
            end_entry_field_delimeter);

    packet_entry_count += 1;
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


// Parses an indented file describing the packets format, the output string is
// stored in *out, caller is responsible to free the memory.
error__t parse_raw_packet(
    const char *config_file, char **out)
{
    fa_entries = malloc(MAX_ENTRY_COUNT * sizeof(struct fa_entry));
    struct indent_parser parser = {
      .parse_line = parse_section,
    };

    error__t error =
        parse_indented_file(config_file, &parser)  ?:
        DO(*out = strndup(formatted_packet, MAX_PACKET_STRING_LENGTH));

    return error;
}


/* ************************************************************************* */


// Count the number of delimeters inside of the string
static unsigned int count_fields(const char *string)
{
    unsigned int tally = 0;
    while (*string != '\0')
    {
        tally += *string == field_delimeter;
        string++;
    }
    return tally;
}

static size_t bits_to_bytes(unsigned int num_bits)
{
    return num_bits / 8;
}


error__t parse_formatted_packet(
    const char **packet_string, struct fa_field **out_fields,
    unsigned int *field_count, unsigned int *fa_entry_count)
{
    unsigned int initial_estimate = count_fields(*packet_string);
    *out_fields = CALLOC(struct fa_field, initial_estimate);
    error__t error = ERROR_OK;
    while (!error && **packet_string != '\0')
    {
        char instance_name[MAX_INSTANCE_NAME_LENGTH];
        error =
            parse_alphanum_name(packet_string,
                instance_name, MAX_INSTANCE_NAME_LENGTH)  ?:
            parse_char(packet_string, id_delimeter)  ?:
            parse_char(packet_string, start_entry_field_delimeter);

        if (!error)
            (*fa_entry_count)++;

        // Parsing the fields
        while (!error  && !read_char(packet_string, end_entry_field_delimeter))
        {
            char field_id[MAX_FIELD_NAME_LENGTH];
            unsigned int field_size = 0;
            char field_name[MAX_FIELD_NAME_LENGTH];
            error =
                parse_alphanum_name(packet_string,
                    field_id, MAX_FIELD_NAME_LENGTH)  ?:
                parse_char(packet_string, id_delimeter)  ?:
                parse_uint(packet_string, &field_size)   ?:
                parse_char(packet_string, field_delimeter)  ?:
                format_string_(field_name, MAX_FIELD_NAME_LENGTH,
                    "%s-%s%c", instance_name, field_id, field_delimeter);

            if (!error)
            {
                (*out_fields)[*field_count] = (struct fa_field) {
                    .id = strdup(field_name),
                    // For the time being just cast each to bytes
                    // Worry about the half byte fields later
                    .size = (unsigned int) bits_to_bytes(field_size),
                };
                (*field_count)++;
            }
        }

        skip_whitespace(packet_string);
    }

    return error  ?:
        TEST_OK_(*field_count < MAX_FA_FIELD_COUNT,
        "Too many fields. %d > %d", *field_count, MAX_FA_FIELD_COUNT);
}



error__t count_fields_in_entry(
    const char *packet_string, unsigned int fa_entry_count,
    unsigned int entry_id, unsigned int *entry_field_count)
{
    error__t error = TEST_OK(entry_id < fa_entry_count);
    if (error)
        return error;

    unsigned int current_entry = 0;
    while (current_entry != entry_id)
    {
        while (!read_char(&packet_string, end_entry_field_delimeter))
            packet_string++;

        current_entry++;
    }

    char *entry_string_to_end = strdup(packet_string);
    char token_delimeter[3];
    sprintf(token_delimeter, "%c ", end_entry_field_delimeter);
    char *entry_string = strtok(entry_string_to_end, token_delimeter);
    *entry_field_count = count_fields(entry_string);
    free(entry_string_to_end);
    return error;
}


// Uses the mask to find the offset for each entry
error__t initialise_offset_list(
    struct fa_field *in_fields, const struct filter_mask *mask,
    unsigned int masked_field_count, size_t **offset_list)
{
    error__t error = TEST_IO(*offset_list =
        calloc(masked_field_count, sizeof(size_t)));
    size_t sum = 0;
    for (unsigned int i = 0; !error  &&  i < masked_field_count; i++)
    {
        sum += in_fields[unmask_id(i)].size;
        (*offset_list)[i] = sum;
    }

    return error;
}


// Returns the size of the input defined in the configuration file
size_t get_input_line_size(struct fa_field *field_list, unsigned int field_count)
{
    unsigned int sum = 0;
    for (unsigned int id = 0; id < field_count; id++)
        sum += field_list[id].size;

    return sum;
}

// Returns the size of na input line after applying the mask
size_t masked_line_size(
    struct fa_field *field_list, size_t *offset_list,
    unsigned int masked_field_count)
{
    unsigned int final_id = masked_field_count - 1;
    size_t penultimate_offset = offset_list[final_id];
    struct fa_field final_field = field_list[unmask_id(final_id)];
    return penultimate_offset + final_field.size;
}
