struct fa_entry;
struct filter_mask;

struct fa_field {
    char *id;
    unsigned int size;  // bytes
};


error__t parse_raw_packet(
    const char *config_file,char **out);
error__t parse_formatted_packet(
    const char **packet_string, struct fa_field **out_fields,
    unsigned int *field_count, unsigned int *entry_count);

error__t initialise_offset_list(
    struct fa_field *in_fields, const struct filter_mask *mask,
    unsigned int masked_field_count, size_t **offset_list);

error__t count_fields_in_entry(
    const char *packet_string, unsigned int fa_entry_count,
    unsigned int entry_id, unsigned int *entry_field_count);

size_t get_input_line_size(struct fa_field *field_list, unsigned int field_count);

size_t masked_line_size(
    struct fa_field *field_list, size_t *offset_list,
    unsigned int masked_field_count);
error__t get_row_index(const char *id, const char field);
