
error__t parse_datetime(const char **string, struct timespec *ts);

error__t parse_date_or_time(
    const char *format, const char *error_message,
    const char **string, struct tm *tm, long *nsecs);

/* Parses optional number of the form .nnnnnnnnn expressing a fraction of a
 * second, converts into nanoseconds, allowing up to 9 digits. */
error__t parse_nanoseconds(const char **string, long *nsec);


error__t parse_seconds(const char **string, struct timespec *ts);


/* time-or-seconds = "T" date-time | "S" seconds [ "." nanoseconds ] . */
error__t parse_time_or_seconds(const char **string, uint64_t *microseconds);

/* All buffered times are represented in microseconds in the Unix epoch. */
uint64_t _pure ts_to_microseconds(const struct timespec *ts);

error__t parse_time(const char **string, struct timespec*ts);

/* Parses time in hh:mm:ss[Y] format representing time today or yesterday. */
error__t parse_today(const char **string, struct timespec *ts);
