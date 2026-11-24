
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

#include "fa_sniffer.h"

#include "mask.h"

#include "indexer.h"

#define MAX_DESCRIPTIONS_LENGTH 1024

#define A (1 << 0)
#define B (1 << 1)
#define C (1 << 2)
#define D (1 << 3)
#define S (1 << 4)
#define Q (1 << 5)

#define DEV_VALID_FIELDS \
    ( A | B )
#define EBPM_VALID_FIELDS \
    ( A | B | C | D | S | Q )
#define XBPM_VALID_FIELDS \
    ( A | B | C | D )


struct hash_table *index_config;

static unsigned int output_fa_count = 0;
static unsigned int curr_index = 0;



// Union to allow for iteration of elements
union entry_description {
    struct {
        const char *d_name;
        const char *x_name;
        const char *y_name;
        const char *s_name;
        const char *q_name;
    };
    const char *descriptions[5];
};

enum desc_count {
    DEV = 3,
    EBPM = 5,
    XBPM = 3,
};

struct entry_config {
    // Is used to identify the number of
    enum desc_count desc_count;
    // The row of the start of the fa_entry
    unsigned int starting_index;
    // Mask for the valid fields in the entry
    unsigned int valid_fields;
    union entry_description desc;
};


#define UPPER_ebpm  EBPM
#define UPPER_xbpm  XBPM
#define UPPER_dev   DEV

#define TO_UPPER(tok)  CONCATENATE(UPPER_, tok)


static error__t parse_descriptions(
    void *context, const char **line, struct indent_parser *next_parser)
{
    size_t line_length = strlen(*line);
    struct entry_config *config = context;
    error__t error =
        TEST_OK_(line_length < MAX_DESCRIPTIONS_LENGTH,
            "Line too long");

    if (error)
        return error;

    // Split the line into its tokens from the delimeter
    char *token, *str, *tofree;
    tofree = str = strndup(*line, MAX_DESCRIPTIONS_LENGTH);
    unsigned int count = 0;
    const char *delimeter = ",";
    while ((token = strsep(&str, delimeter)))
    {
        if (count < config->desc_count)
            config->desc.descriptions[count] = token;

        count++;
    }

    error = TEST_OK_(count == config->desc_count,
        "Incorrect number of delimeters");
    if (error)
    {
        free(tofree);
        return error;
    }
    else
        // Need to increment line for the indent parser
        *line += line_length;

    return error;
 }


#define PARSE_BPM(_bpm_type)                                                 \
    static error__t parse_##_bpm_type(                                       \
        void *context, const char **line, struct indent_parser *next_parser) \
    {                                                                        \
        struct hash_table **table = context;                                 \
        struct entry_config *config = malloc(sizeof(struct entry_config));   \
        unsigned int valid_field_mask = (unsigned int)                       \
            CONCATENATE(TO_UPPER(_bpm_type), _VALID_FIELDS);                 \
        *config = (struct entry_config) {                                    \
            .desc_count = TO_UPPER(_bpm_type),                               \
            .starting_index = curr_index,                                    \
            .valid_fields = valid_field_mask};                               \
        *next_parser = (struct indent_parser) {                              \
            .context = config,                                               \
            .parse_line = parse_descriptions,                                \
        };                                                                   \
        char bpm_name[32];                                                   \
        return                                                               \
            parse_alphanum_name(line, bpm_name, ARRAY_SIZE(bpm_name))  ?:    \
            TEST_OK_(!hash_table_insert(*table, bpm_name, config),           \
                "Duplicate bpm name (%s)", bpm_name)  ?:                     \
            DO(curr_index += (unsigned int)                                  \
                __builtin_popcount(valid_field_mask));                       \
    }


PARSE_BPM(ebpm);
PARSE_BPM(xbpm);
PARSE_BPM(dev);


struct bpm_config
{
    const char *name;
    error__t (*parse_function) (void *, const char **, struct indent_parser *);
};

#define CONFIG(_bpm_type) \
    { #_bpm_type, parse_##_bpm_type }

struct bpm_config bpm_config[] = {
    CONFIG(dev),
    CONFIG(ebpm),
    CONFIG(xbpm)
};


static error__t parse_section(
    void *context, const char **line, struct indent_parser *next_parser)
{
    char bpm_type[32];
    error__t error = parse_name(line, bpm_type, sizeof(bpm_type));

    for (unsigned int i = 0; !error && i < ARRAY_SIZE(bpm_config); i++)
    {
        if (strncmp(
            bpm_type, bpm_config[i].name, strlen(bpm_config[i].name)) == 0)
        {
            *next_parser = (struct indent_parser) {
                .context = context,
                .parse_line = bpm_config[i].parse_function
            };
            return ERROR_OK;
        }
    }

    return error  ?:  FAIL_("Unknown BPM type (%s)", bpm_type);
}


static error__t validate_table(void)
{
    size_t count = hash_table_count(index_config);
    return TEST_OK_((unsigned int) count == output_fa_count,
        "%lu BPM's are configured, expected %u",
        count, output_fa_count);
}


error__t initialise_indexer(
    const char *config_file, unsigned int fa_entry_count,
    const struct filter_mask *mask)
{
    output_fa_count = count_mask_bits(mask, fa_entry_count);
    index_config = hash_table_create(true);

    struct indent_parser parser = {
      .context = &index_config,
      .parse_line = parse_section,
    };

    error__t error =
        parse_indented_file(config_file, &parser)  ?:
        validate_table();

    return error;
}
