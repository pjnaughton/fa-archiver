
#include <math.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <unistd.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <pthread.h>
#include <fcntl.h>

#include "common.h"
#include "error.h"
#include "parse.h"

#include "parse_time.h"

error__t parse_nanoseconds(const char **string, long *nsec)
{
    error__t error = ERROR_OK;
    if (read_char(string, '.')  &&  '0' <= **string  &&  **string <= '9')
    {
        /* Annoyingly complicated.  Just want to interpret .nnnnnnnn as an
         * integer nanoseconds, but want it to behave as if it was a decimal
         * fraction -- so need to count number of digits parsed and fixup
         * afterwards! */
        uint32_t value;
        unsigned short digits;
        error = parse_uint32(string, &value)  ?:
            DO(digits = (unsigned short) log10((double) value))  ?:
            TEST_OK_(digits <= 9, "Too many digits for ns");
        while (!error && digits++ < 9)
            *nsec *= 10;
    }
    else
        *nsec = 0;
    return error;
}


static error__t parse_date_or_time(
    const char *format, const char *error_message,
    const char **string, struct tm *tm, long *nsecs)
{
    char *end = strptime(*string, format, tm);
    tm->tm_isdst = -1;              // strptime() doesn't actually set this.
    return
        TEST_OK_(end, "%s", error_message)  ?:
        DO(*string = end)  ?:
        parse_nanoseconds(string, nsecs);
}


error__t parse_datetime(const char **string, struct timespec *ts)
{
    struct tm tm;
    return
        parse_date_or_time(
            "%Y-%m-%dT%H:%M:%S",
            "Incomplete date time, should be yyyy-mm-ddThh:mm:ss",
            string, &tm, &ts->tv_nsec)  ?:
        TEST_IO_(
            /* Convert tm into seconds, using the appropriate conversion
             * function depending on whether UTC has been requested. */
            ts->tv_sec = (read_char(string, 'Z') ? timegm : mktime)(&tm),
            "Unable to convert date");
}


static error__t parse_seconds(const char **string, struct timespec *ts)
{
    int sec;
    return
        parse_int(string, &sec)  ?:
        parse_nanoseconds(string, &ts->tv_nsec)  ?:
        DO(ts->tv_sec = sec);
}


/* time-or-seconds = "T" date-time | "S" seconds [ "." nanoseconds ] . */
error__t parse_time_or_seconds(const char **string, uint64_t *microseconds)
{
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 0 };
    error__t error = ERROR_OK;
    if (read_char(string, 'T'))
        error = parse_datetime(string, &ts);
    else if (read_char(string, 'S'))
        error = parse_seconds(string, &ts);
    else
        error = FAIL_("Expected T or S for timestamp");
    *microseconds = ts_to_microseconds(&ts);
    return error  ?:  TEST_OK_(ts.tv_sec > 0, "Timestamp ridiculously early");
}

error__t parse_time(const char **string, struct timespec*ts)
{
    struct tm tm;
    return parse_date_or_time(
        "%H:%M:%S",
        "Incomplete time, should be hh-mm-ss",
        string, &tm, &ts->tv_nsec)  ?:
        DO(ts->tv_sec = tm.tm_sec + 60 * (tm.tm_min + 60 * tm.tm_hour));
}

/* Returns seconds at midnight this morning for time of day relative timestamp
 * specification.  This uses the current timezone. */
static time_t midnight_today(void)
{
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    tm.tm_sec = 0;
    tm.tm_min = 0;
    tm.tm_hour = 0;
    time_t midnight;
    ASSERT_IO(midnight = mktime(&tm));
    return midnight;
}


error__t parse_today(const char **string, struct timespec *ts)
{
    return
        parse_time(string, ts)  ?:
        DO(ts->tv_sec += midnight_today())  ?:
        IF(read_char(string, 'Y'),
            DO(ts->tv_sec -= 24 * 3600));
}


uint64_t ts_to_microseconds(const struct timespec *ts)
{
    return 1000000 * (uint64_t) ts->tv_sec + (uint64_t) ts->tv_nsec / 1000;
}
