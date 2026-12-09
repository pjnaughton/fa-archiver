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

#include "layout.h"

/* ************************************************************************* */
/* Packet Parsing */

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


struct fa_field {
    char *id;
    unsigned int size;
};



static const char field_delimeter = ',';
static const char id_delimeter = '-';
static const char end_entry_field_delimeter = ']';
static const char start_entry_field_delimeter = '[';

static unsigned int entry_count = 0;
static unsigned int packet_entry_count = 0;
static unsigned int packet_field_count = 0;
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
        packet_field_count += 1;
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
    const char *config_file, char **out, unsigned int *fa_field_count)
{
    fa_entries = malloc(MAX_ENTRY_COUNT * sizeof(struct fa_entry));
    struct indent_parser parser = {
      .parse_line = parse_section,
    };

    error__t error =
        parse_indented_file(config_file, &parser)  ?:
        DO(*out = strndup(formatted_packet, MAX_PACKET_STRING_LENGTH);
           *fa_field_count = packet_field_count);

    return error;
}


/* ************************************************************************* */
/* Formatted packet parsing */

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


/* We know in the future there will be sub byte size fields*/
static size_t bits_to_bytes(unsigned int num_bits)
{
    return num_bits / 8;
}


static error__t parse_formatted_packet(
    const char **packet_string, struct fa_field **out_fields,
    unsigned int fa_field_count)
{
    unsigned int initial_estimate = count_fields(*packet_string);
    *out_fields = CALLOC(struct fa_field, initial_estimate);
    error__t error = ERROR_OK;
    unsigned int field_count = 0;
    while (!error && **packet_string != '\0')
    {
        char instance_name[MAX_INSTANCE_NAME_LENGTH];
        error =
            parse_alphanum_name(packet_string,
                instance_name, MAX_INSTANCE_NAME_LENGTH)  ?:
            parse_char(packet_string, id_delimeter)  ?:
            parse_char(packet_string, start_entry_field_delimeter);

        // Parsing the fields
        while (!error  && **packet_string != '\0'  &&
               !read_char(packet_string, end_entry_field_delimeter))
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
                (*out_fields)[field_count] = (struct fa_field) {
                    .id = strdup(field_name),
                    // For the time being just cast each to bytes
                    // Worry about the half byte fields later
                    .size = (unsigned int) bits_to_bytes(field_size),
                };
                field_count++;
            }
        }

        skip_whitespace(packet_string);
    }

    return error  ?:
        TEST_OK_(field_count < MAX_FA_FIELD_COUNT,
            "Too many fields. %d > %d", field_count, MAX_FA_FIELD_COUNT);
        TEST_OK_(field_count == fa_field_count,
            "Inconsistent field count");
}

/* ************************************************************************* */
/* Mask */

unsigned int count_mask_bits(
    const struct filter_mask *mask, unsigned int fa_entry_count)
{
    unsigned int count = 0;
    for (unsigned int bit = 0; bit < fa_entry_count; bit ++)
        if (test_mask_bit(mask, bit))
            count ++;
    return count;
}


unsigned int format_raw_mask(
    const struct filter_mask *mask, unsigned int fa_field_count, char *buffer)
{
    for (unsigned int i = fa_field_count / 8; i > 0; i --)
        buffer += sprintf(buffer, "%02X", mask->mask[i - 1]);
    return 4 * fa_field_count;
}



static error__t parse_id(
    const char **string, unsigned int fa_field_count, unsigned int *id)
{
    return
        parse_uint(string, id)  ?:
        TEST_OK_(*id < fa_field_count, "id %u out of range", *id);
}


/* Parses a mask in the form generated by format_raw_mask(), namely a sequence
 * of hex digits. */
static error__t parse_raw_mask(
    const char **string, unsigned int fa_entry_count, struct filter_mask *mask)
{
    unsigned int count = fa_entry_count / 4;        // 4 bits per nibble
    for (unsigned int i = count; i > 0; i--)
    {
        unsigned int ch = **string;
        unsigned int nibble;
        if ('0' <= ch  &&  ch <= '9')
            nibble = ch - '0';
        else if ('A' <= ch  &&  ch <= 'F')
            nibble = ch - 'A' + 10;
        else if (ch == '\0')
            return FAIL_("Mask too short");
        else
            return FAIL_("Unexpected character in mask");

        *string += 1;
        // 2 nibbles per byte
        mask->mask[i / 2] |= (uint8_t) (nibble << (4 * (i % 2)));
    }
    return
        TEST_OK_(count_mask_bits(mask, fa_entry_count) > 0,
            "Empty request mask");
}


error__t parse_mask(
    const char **string, unsigned int fa_entry_count, struct filter_mask *mask)
{
    memset(mask->mask, 0, sizeof(mask->mask));

    if (read_char(string, 'R'))
        return parse_raw_mask(string, fa_entry_count, mask);

    error__t error = ERROR_OK;
    do {
        unsigned int id;
        error = parse_id(string, fa_entry_count, &id);
        if (!error)
        {
            unsigned int end_id = id;
            if (read_char(string, '-'))
                error =
                    parse_id(string, fa_entry_count, &end_id)  ?:
                    TEST_OK_(id <= end_id,
                        "Range %d-%d is empty", id, end_id);
            for (unsigned int i = id; !error  &&  i <= end_id; i ++)
                set_mask_bit(mask, i);
        }
    } while (!error  &&  read_char(string, ','));

    return error;
}


/* Support functions for format_mask() to help safely write values into a
 * string. */
static error__t write_string(char **string, size_t *length, const char *value)
{
    size_t value_len = strlen(value);
    if (value_len + 1 < *length)
    {
        memcpy(*string, value, value_len + 1);
        *string += value_len;
        *length -= value_len;
        return ERROR_OK;
    }
    else
        return FAIL_("Failed to write string (%s)", value);
}

static error__t write_uint(char **string, size_t *length, unsigned int value)
{
    char buffer[24];
    sprintf(buffer, "%d", value);
    return write_string(string, length, buffer);
}

static error__t write_range(
    char **string, size_t *length,
    unsigned int start, unsigned int end, bool first)
{
    return
        IF(!first, write_string(string, length, ","))  ?:
        write_uint(string, length, start)  ?:
        IF(end > start,
            write_string(string, length, "-")  ?:
            write_uint(string, length, end));
}

error__t format_readable_mask(
    const struct filter_mask *mask, unsigned int fa_entry_count,
    char *string, size_t length)
{
    error__t error = ERROR_OK;
    bool in_range = false;
    bool first = true;
    unsigned int range_start = 0;
    *string = '\0';
    for (unsigned int id = 0; !error  &&  id < fa_entry_count; id ++)
    {
        bool set = test_mask_bit(mask, id);
        if (set  &&  !in_range)
        {
            /* Starting a new range of values.  Write the first number. */
            in_range = true;
            range_start = id;
        }
        else if (!set  &&  in_range)
        {
            /* End of range, now write it out. */
            error = write_range(&string, &length, range_start, id - 1, first);
            in_range = false;
            first = false;
        }
    }
    if (!error  &&  in_range)
        error = write_range(
            &string, &length, range_start, fa_entry_count - 1, first);
    return error;
}


unsigned int format_mask(
    const struct filter_mask *mask, unsigned int fa_entry_count, char *buffer)
{
    if (format_readable_mask(mask, fa_entry_count, buffer, fa_entry_count / 4))
        return (unsigned int) strlen(buffer);
    else
    {
        buffer[0] = 'R';
        return format_raw_mask(mask, fa_entry_count, buffer + 1);
    }
}


/* Generates a mask with all bits set */
static error__t generic_mask(unsigned int fa_field_count, struct filter_mask *mask)
{
    char mask_buff[fa_field_count];
    sprintf(mask_buff, "0-%u", fa_field_count - 1);
    const char *cMask_buff = mask_buff;
    return parse_mask(&cMask_buff, fa_field_count, mask);
}

/* ************************************************************************* */
/* Block Layouts */

struct masked_layout fa_major_layout;
struct input_layout input_layout;

struct layouts layouts;

static error__t read_sizes(
    unsigned int *out, struct filter_mask *mask,
    struct fa_field *fa_fields, unsigned int fa_field_count,
    unsigned int *count)
{
    *count = 0;
    for (unsigned int i = 0; i < fa_field_count; i++)
    {
        if (test_mask_bit(mask, i))
            out[(*count)++] = fa_fields[i].size;
    }

    return TEST_OK(*count == count_mask_bits(mask, fa_field_count));
}


static error__t calculate_offsets(
    struct layout *layout, unsigned int fa_field_count)
{
    size_t offset = 0;
    for (unsigned int i = 0; i < layout->field_count; i++)
    {
        layout->field_offset[i] = offset;
        layout->row_offset[i] = layout->field_offset[i] * layout->columns;
        offset += layout->size[i];
    }

    return ERROR_OK;
}


static error__t initialise_layout(
    struct layout *layout, struct fa_field *fa_fields,
    unsigned int fa_field_count, unsigned int columns, unsigned int base_offset,
    struct filter_mask mask)
{
    *layout = (struct layout) {
        .mask = mask,
        .columns = columns,
    };

    unsigned int count = 0;
    error__t error =
        read_sizes(layout->size, &mask, fa_fields, fa_field_count, &count)  ?:
        DO(layout->field_count = count)  ?:
        calculate_offsets(layout, fa_field_count)  ?:
        DO(layout->line_size =
            layout->field_offset[count - 1] + layout->size[count -1])  ?:
        DO(layout->block_size = layout->line_size * layout->columns;);

    return error ?: DO(layout = layout);
}


static error__t initialise_masked_layout(
    struct fa_field *fa_fields, unsigned int fa_field_count,
    unsigned int columns, unsigned int base_offset, struct filter_mask mask)
{
    error__t error = initialise_layout(
        &fa_major_layout.layout, fa_fields,
        fa_field_count, columns, base_offset, mask);

    unsigned int n = 0;
    for (unsigned int i = 0; !error  &&  i < fa_field_count; i++)
    {
        if (test_mask_bit(&mask, i))
            fa_major_layout.source_id[n++].id = i;
    }

    return error;
}


static error__t initialise_input_layout(
    struct fa_field *fa_fields, unsigned int fa_field_count,
    unsigned int columns, struct filter_mask mask)
{
    unsigned int base_offset = 0;
    return initialise_layout(
        &input_layout.layout, fa_fields,
        fa_field_count, columns, base_offset, mask);
}



error__t initialise_layouts(
    const char **packet_string,
    struct filter_mask archive_mask,
    unsigned int fa_field_count,
    unsigned int input_columns,
    unsigned int major_columns)
{
    struct fa_field *fa_fields = NULL;
    struct filter_mask input_mask;

    return
        DO_FINALLY(
            parse_formatted_packet(packet_string, &fa_fields, fa_field_count)  ?:
            generic_mask(fa_field_count, &input_mask)  ?:
            initialise_input_layout(fa_fields, fa_field_count,
                input_columns, input_mask) ?:
            initialise_masked_layout(fa_fields, fa_field_count,
                major_columns, 0, archive_mask)  ?:
            DO(layouts = (struct layouts) {
                .input_layout = input_layout,
                .major_layout = fa_major_layout,
               }),
        // Finally
        DO(free(fa_fields)));
}


const struct layouts *get_layouts()
{
    return &layouts;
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

error__t write_fa_ids(
    struct buffered_file *output, const struct filter_mask *archive_mask)
{
    return ERROR_OK;
}

