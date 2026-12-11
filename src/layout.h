#define MAX_FA_FIELD_COUNT 2048

struct decimated_data {
    int32_t mean, min, max, std;
};

#define DECIMATED_DATA_SIZE sizeof(struct decimated_data)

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

static inline bool test_mask_bit(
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

struct layout {
    // Mask for this layout
    struct filter_mask mask;
    // Offset to the start of the fields row
    size_t row_offset[MAX_FA_FIELD_COUNT];
    size_t field_offset[MAX_FA_FIELD_COUNT];
    // Size in bytes of a line
    size_t line_size;
    // Number of samples per row
    size_t columns;
    // Offset to the block
    size_t base_offset;
    // Total size of the block
    size_t block_size;
    // Number fields stored in the block
    unsigned int field_count;
    // Size of each field in bytes
    unsigned int size[MAX_FA_FIELD_COUNT];
};

struct input_id { unsigned int id; };
struct masked_id { unsigned int id; };


struct input_layout {
    struct layout layout;
};


struct masked_layout {
    struct layout layout;
    struct input_id source_id[MAX_FA_FIELD_COUNT];
};

struct layouts {
    struct input_layout input_layout;
    struct masked_layout major_layout;
    struct masked_layout d_layout;
};

const struct layouts* get_layouts (void);

error__t parse_raw_packet(
    const char *config_file, char **out, unsigned int *fa_field_count);

error__t initialise_layouts(
    const char **packet_string,
    struct filter_mask archive_mask,
    unsigned int fa_field_count,
    unsigned int input_columns,
    unsigned int major_columns,
    unsigned int first_decimation,
    unsigned int second_decimation);

error__t count_fields_in_entry(
    const char *packet_string, unsigned int fa_entry_count,
    unsigned int entry_id, unsigned int *entry_field_count);


static inline size_t layout_offset(
    const struct layout *l, unsigned int id, size_t sample)
{
    return l->row_offset[id] + sample * l->size[id];
}

#define LAYOUT_HELPER(type)                                                \
    static inline size_t type##_size(                                      \
        const struct type##_layout *l, struct type##_id id)                \
    {                                                                      \
        return l->layout.size[id.id];                                      \
    }                                                                      \
                                                                           \
    static inline size_t type##_row(                                       \
        const struct type##_layout *l, struct type##_id id)                \
    {                                                                      \
        return l->layout.row_offset[id.id];                                \
    }                                                                      \
                                                                           \
                                                                           \
                                                                           \
    static inline size_t type##_offset(                                    \
        const struct type##_layout *l, struct type##_id id, size_t sample) \
    {                                                                      \
        return                                                             \
            layout_offset(&l->layout, id.id, sample);                      \
    }                                                                      \


LAYOUT_HELPER(input)
LAYOUT_HELPER(masked)


static inline struct input_id masked_source(
    const struct masked_layout *l, struct masked_id id)
{
    return l->source_id[id.id];
}


