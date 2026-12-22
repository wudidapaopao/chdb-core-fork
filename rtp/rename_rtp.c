/* Lab: rename directories of freshly written files while Microsoft Defender's real-time protection is on.
   usage: rename_rtp <root> <seconds>
   Each round writes a directory of small files, as an INSERT does, and renames it in one of four ways: with a slash at
   the end of both paths (what chDB 26.12.0 does), of the first, of the second, or without. Says how many first
   attempts failed, with which error, and how long the same rename took to succeed when it was tried again. */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

static const wchar_t *files[] = { L"data.bin", L"data.cmrk4", L"primary.cidx", L"checksums.txt", L"columns.txt", L"count.txt",
    L"serialization.json", L"metadata_version.txt", L"default_compression_codec.txt", L"columns_substreams.txt" };
#define N_FILES (sizeof(files) / sizeof(files[0]))

static void fill(const wchar_t *dir, unsigned seed)
{
    static char data[65536];
    wchar_t p[1024];
    CreateDirectoryW(dir, NULL);
    for (size_t i = 0; i < N_FILES; ++i)
    {
        for (size_t j = 0; j < sizeof(data); j += 7) data[j] = (char)(seed = seed * 1103515245 + 12345);
        swprintf(p, 1024, L"%ls/%ls", dir, files[i]);
        HANDLE h = CreateFileW(p, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h == INVALID_HANDLE_VALUE) { printf("cannot create %ls: %lu\n", p, GetLastError()); continue; }
        DWORD n; WriteFile(h, data, i == 0 ? 60000 : (DWORD)(37 * (i + 1)), &n, NULL); CloseHandle(h);
    }
}

static void wipe(const wchar_t *dir)
{
    wchar_t p[1024];
    for (size_t i = 0; i < N_FILES; ++i) { swprintf(p, 1024, L"%ls/%ls", dir, files[i]); DeleteFileW(p); }
    RemoveDirectoryW(dir);
}

int wmain(int argc, wchar_t **argv)
{
    if (argc < 3) return 2;
    static const char *names[4] = { "no slash", "slash after the source", "slash after the target", "both slashes" };
    int runs[4] = {0}, failed[4] = {0}, never[4] = {0};
    DWORD errors[4][8] = {{0}}; int counts[4][8] = {{0}}; double worst[4] = {0};
    CreateDirectoryW(argv[1], NULL);
    double seconds = _wtof(argv[2]);
    ULONGLONG begin = GetTickCount64();
    for (int n = 0; (GetTickCount64() - begin) / 1000.0 < seconds; ++n)
    {
        int v = n % 4;
        wchar_t from[1024], to[1024], f[1024], t[1024];
        swprintf(from, 1024, L"%ls/tmp_insert_%d", argv[1], n); swprintf(to, 1024, L"%ls/all_%d", argv[1], n);
        swprintf(f, 1024, v & 1 ? L"%ls/" : L"%ls", from); swprintf(t, 1024, v & 2 ? L"%ls/" : L"%ls", to);
        fill(from, (unsigned)n);
        ++runs[v];
        LARGE_INTEGER t0, t1, hz; QueryPerformanceFrequency(&hz); QueryPerformanceCounter(&t0);
        if (!MoveFileExW(f, t, MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        {
            DWORD e = GetLastError();
            ++failed[v];
            for (int i = 0; i < 8; ++i) if (counts[v][i] == 0 || errors[v][i] == e) { errors[v][i] = e; ++counts[v][i]; break; }
            int ok = 0;
            for (int i = 0; i < 100 && !ok; ++i) { Sleep(2); ok = MoveFileExW(f, t, MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH); }
            QueryPerformanceCounter(&t1);
            double ms = 1000.0 * (double)(t1.QuadPart - t0.QuadPart) / (double)hz.QuadPart;
            if (!ok) ++never[v]; else if (ms > worst[v]) worst[v] = ms;
        }
        wipe(from); wipe(to);
    }
    for (int v = 0; v < 4; ++v)
    {
        printf("  %-24s %6d renames, %d failed at first, %d still after 200 ms, longest wait %.0f ms;", names[v], runs[v], failed[v], never[v], worst[v]);
        for (int i = 0; i < 8 && counts[v][i]; ++i) printf(" error %lu x%d", errors[v][i], counts[v][i]);
        printf("\n");
    }
    return 0;
}
