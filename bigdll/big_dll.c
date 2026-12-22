/* Lab: with real-time protection on, for how long does Windows refuse to rename the directory of a DLL that was just
   written? usage: big_dll <libchdb.dll> <root> <rounds> <bytes to change at the end, so that no scan is cached> */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

static double seconds(LARGE_INTEGER since)
{
    LARGE_INTEGER now, hz;
    QueryPerformanceCounter(&now); QueryPerformanceFrequency(&hz);
    return (double)(now.QuadPart - since.QuadPart) / (double)hz.QuadPart;
}

/* Tries until it works, for up to a minute; says how long it took and with which errors. */
#define UNTIL_IT_WORKS(what, expression) \
    do { \
        LARGE_INTEGER t; QueryPerformanceCounter(&t); \
        DWORD first = 0, last = 0; int tries = 0; BOOL ok; \
        while (!(ok = (expression)) && seconds(t) < 40) { last = GetLastError(); if (!tries++) first = last; Sleep(5); } \
        printf("    %-26s %s after %7.3f s, %d refused (first %lu, last %lu)\n", what, ok ? "ok" : "NEVER", seconds(t), tries, first, last); \
        fflush(stdout); \
    } while (0)

int main(int argc, char **argv)
{
    if (argc < 4) return 2;
    HANDLE in = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    LARGE_INTEGER size; GetFileSizeEx(in, &size);
    char *data = malloc((size_t)size.QuadPart);
    for (LONGLONG at = 0; at < size.QuadPart;) { DWORD n, want = (DWORD)min((LONGLONG)(16 << 20), size.QuadPart - at); if (!ReadFile(in, data + at, want, &n, NULL) || !n) { printf("read %lu\n", GetLastError()); return 1; } at += n; }
    CloseHandle(in);
    CreateDirectoryA(argv[2], NULL);
    for (int round = 0; round < atoi(argv[3]); ++round)
    {
        char tmp[600], final[600], file[700], file2[700];
        snprintf(tmp, sizeof(tmp), "%s\\.tmp-%d", argv[2], round); snprintf(final, sizeof(final), "%s\\final-%d", argv[2], round);
        snprintf(file, sizeof(file), "%s\\libchdb.dll", tmp); snprintf(file2, sizeof(file2), "%s\\libchdb.dll", final);
        CreateDirectoryA(tmp, NULL);
        LARGE_INTEGER t; QueryPerformanceCounter(&t);
        HANDLE out = CreateFileA(file, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
        for (LONGLONG at = 0; at < size.QuadPart;) { DWORD n, want = (DWORD)min((LONGLONG)(1 << 20), size.QuadPart - at); WriteFile(out, data + at, want, &n, NULL); at += n; }
        /* Other bytes after the image each time: a file Defender has not seen. */
        char tail[64]; int n_tail = snprintf(tail, sizeof(tail), "round %d %llu", round, (unsigned long long)GetTickCount64()); DWORD n;
        WriteFile(out, tail, (DWORD)n_tail, &n, NULL);
        FlushFileBuffers(out);
        double written = seconds(t);
        CloseHandle(out);
        printf("  round %d: written in %.3f s, closed after %.3f s more\n", round, written, seconds(t) - written);
        UNTIL_IT_WORKS("rename the directory", MoveFileExA(tmp, final, 0));
        HMODULE dll = NULL;
        UNTIL_IT_WORKS("load the DLL", (dll = LoadLibraryExA(file2, NULL, LOAD_WITH_ALTERED_SEARCH_PATH)) != NULL);
        FreeLibrary(dll);
        UNTIL_IT_WORKS("delete the DLL", DeleteFileA(file2));
        UNTIL_IT_WORKS("remove the directory", RemoveDirectoryA(final));
    }
    return 0;
}
