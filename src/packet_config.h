
#define MAX_FA_ENTRY_COUNT 1024

struct fa_entry;

error__t initialise_field_list(const char *config_file);
error__t initialise_offset_list(void);

unsigned int get_field_count(void);
size_t get_field_size(unsigned int id);
ssize_t get_field_offset(int masked_id);
size_t get_input_line_size(void);

error__t get_row_index(const char *id, const char field);
