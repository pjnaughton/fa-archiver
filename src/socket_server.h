

error__t initialise_server(
    struct buffer *fa_buffer, struct buffer *decimated,
    unsigned int events_fa_id, const char *server_name,
    const char *bind_address, int port, bool extra, bool reuseaddr);
error__t start_server(void);
void terminate_server(void);

/* Reports error status on the connected socket and calls pop_error_handling().
 * If there is no error to report then a single null byte is written to the
 * socket to signal a valid status. */
bool report_socket_error(
    error__t error, struct buffered_file *file, char* client_name);
/* Controls buffering of socket. */
/* Using cork should be harmless and should increase write efficiency. */
error__t set_socket_cork(char *client_name, bool cork);
