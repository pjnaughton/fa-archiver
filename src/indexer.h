
#define MAX_FA_ENTRY_COUNT 1024

struct fa_entry;

error__t initialise_indexer(const char *config_file);

unsigned int fa_field_count(void);
size_t fa_field_size(unsigned int id);
ssize_t fa_field_offset(int masked_id);
size_t fa_input_line_size(void);

error__t get_row_index(const char *id, const char field);
