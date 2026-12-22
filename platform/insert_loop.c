/* Lab: INSERT into a MergeTree table in a loop. usage: insert_loop <name> <directory> <seconds> */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "chdb.h"

static const char *now(void)
{
    static char text[32];
    SYSTEMTIME t;
    GetSystemTime(&t);
    snprintf(text, sizeof(text), "%02d:%02d:%02d.%03d", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
    return text;
}

static struct { char text[300], first[32], last[32]; int count; } seen[20];
static int failures;

static int query(chdb_connection c, const char *sql, int print)
{
    chdb_result *r = chdb_query(c, sql, "CSV");
    const char *e = r ? chdb_result_error(r) : "no result";
    if (e)
    {
        char text[300];
        snprintf(text, sizeof(text), "%.12s: %.280s", sql, e);
        char *path = strstr(text, "[\""); /* the paths differ, the rest does not */
        if (path) *path = 0;
        for (int i = 0; i < 20; ++i)
        {
            if (seen[i].count && strcmp(seen[i].text, text)) continue;
            if (!seen[i].count++) { strcpy(seen[i].text, text); strcpy(seen[i].first, now()); }
            strcpy(seen[i].last, now());
            break;
        }
        ++failures;
    }
    else if (print) printf("  %s -> %.*s", sql, (int)chdb_result_length(r), chdb_result_buffer(r));
    if (r) chdb_destroy_query_result(r);
    return e == NULL;
}

int main(int argc, char **argv)
{
    if (argc < 4) return 2;
    char path[600];
    snprintf(path, sizeof(path), "--path=%s", argv[2]);
    char *args[] = { "clickhouse", path };
    chdb_connection *c = chdb_connect(2, args);
    if (!c) { printf("%s: cannot connect\n", argv[1]); return 1; }
    query(*c, "SELECT version()", 1);
    query(*c, "CREATE TABLE t (a UInt64, b String) ENGINE = MergeTree ORDER BY a", 0);
    ULONGLONG end = GetTickCount64() + (ULONGLONG)atoi(argv[3]) * 1000;
    int n = 0, good = 0;
    while (GetTickCount64() < end)
    {
        ++n;
        good += query(*c, "INSERT INTO t SELECT number, toString(number) FROM numbers(1000)", 0);
        if (n % 50 == 0)
        {
            query(*c, "OPTIMIZE TABLE t FINAL", 0);
            query(*c, "CREATE TABLE u (a UInt64, b UInt64) ENGINE = MergeTree ORDER BY a", 0);
            query(*c, "INSERT INTO u SELECT number, number FROM numbers(10)", 0);
            query(*c, "ALTER TABLE u DETACH PARTITION tuple()", 0);
            query(*c, "ALTER TABLE u ATTACH PARTITION tuple()", 0);
            query(*c, "ALTER TABLE u UPDATE b = b + 1 WHERE 1 SETTINGS mutations_sync = 1", 0);
            query(*c, "RENAME TABLE u TO v", 0);
            query(*c, "DROP TABLE IF EXISTS u SYNC", 0);
            query(*c, "DROP TABLE IF EXISTS v SYNC", 0);
        }
        Sleep(20);
    }
    printf("%s: %d INSERT, %d worked; %d statements failed\n", argv[1], n, good, failures);
    for (int i = 0; i < 20 && seen[i].count; ++i)
        printf("    %d x %s ... from %s to %s\n", seen[i].count, seen[i].text, seen[i].first, seen[i].last);
    char expected[100];
    snprintf(expected, sizeof(expected), "SELECT count() = %d FROM t", good * 1000);
    query(*c, expected, 1);
    chdb_close_conn(c);
    return 0;
}
