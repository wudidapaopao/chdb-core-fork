/* Lab: how do directory renames fail on this machine, and which call survives?
   usage: rename_stress <root> <iterations> <variant>
   variants: 0 libc++ flags, trailing slash   1 libc++ flags, no trailing slash
             2 REPLACE_EXISTING only, slash   3 no flags, slash   4 no flags, no slash
             5 REPLACE|WRITE_THROUGH, no slash  6 FileRenameInfoEx posix|replace, no slash
             7 REPLACE|COPY, no slash */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

typedef LONG (NTAPI *LastStatus)(void);
static LastStatus last_status;

struct ex_info { DWORD Flags; HANDLE RootDirectory; DWORD FileNameLength; WCHAR FileName[1024]; };

static BOOL posix_rename(const wchar_t *from, const wchar_t *to, DWORD flags)
{
    HANDLE h = CreateFileW(from, DELETE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return FALSE;
    static struct ex_info info;
    memset(&info, 0, sizeof(info));
    info.Flags = flags;
    info.FileNameLength = (DWORD)(wcslen(to) * sizeof(WCHAR));
    wcscpy(info.FileName, to);
    BOOL ok = SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)22, &info, sizeof(info));
    DWORD e = GetLastError();
    CloseHandle(h);
    SetLastError(e);
    return ok;
}

static BOOL do_rename(int variant, const wchar_t *from, const wchar_t *to)
{
    wchar_t f[1024], t[1024];
    int slash = variant == 0 || variant == 2 || variant == 3;
    swprintf(f, 1024, slash ? L"%ls/" : L"%ls", from);
    swprintf(t, 1024, slash ? L"%ls/" : L"%ls", to);
    switch (variant)
    {
        case 0: case 1: return MoveFileExW(f, t, MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        case 2: return MoveFileExW(f, t, MOVEFILE_REPLACE_EXISTING);
        case 3: case 4: return MoveFileExW(f, t, 0);
        case 5: return MoveFileExW(f, t, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        case 6: return posix_rename(f, t, 0x1 | 0x2);
        case 7: return MoveFileExW(f, t, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED);
    }
    return FALSE;
}

static void write_file(const wchar_t *dir, const wchar_t *name, DWORD size)
{
    static char data[65536];
    wchar_t p[1024];
    swprintf(p, 1024, L"%ls/%ls", dir, name);
    HANDLE h = CreateFileW(p, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("cannot create %ls: %lu\n", p, GetLastError()); exit(1); }
    DWORD n;
    WriteFile(h, data, size, &n, NULL);
    CloseHandle(h);
}

static const wchar_t *files[] = { L"data.bin", L"data.cmrk4", L"primary.cidx", L"checksums.txt", L"columns.txt", L"count.txt",
    L"serialization.json", L"metadata_version.txt", L"default_compression_codec.txt", L"columns_substreams.txt" };

static void fill(const wchar_t *dir)
{
    if (!CreateDirectoryW(dir, NULL)) { printf("cannot create directory %ls: %lu\n", dir, GetLastError()); exit(1); }
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i)
        write_file(dir, files[i], (DWORD)(37 * (i + 1)));
}

static void wipe(const wchar_t *dir)
{
    wchar_t p[1024];
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i)
    {
        swprintf(p, 1024, L"%ls/%ls", dir, files[i]);
        DeleteFileW(p);
    }
    RemoveDirectoryW(dir);
}

/* What does each variant return while somebody has a file of the directory open? */
static void held(const wchar_t *root, int variant, DWORD share, const wchar_t *what, int hold_dir)
{
    wchar_t from[1024], to[1024], p[1024];
    swprintf(from, 1024, L"%ls/held_tmp_%d", root, variant);
    swprintf(to, 1024, L"%ls/held_%d", root, variant);
    fill(from);
    if (hold_dir)
        wcscpy(p, from);
    else
        swprintf(p, 1024, L"%ls/%ls", from, files[0]);
    HANDLE h = CreateFileW(p, hold_dir ? FILE_READ_ATTRIBUTES : GENERIC_READ, share, NULL, OPEN_EXISTING, hold_dir ? FILE_FLAG_BACKUP_SEMANTICS : 0, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("cannot open %ls: %lu\n", p, GetLastError()); return; }
    BOOL ok = do_rename(variant, from, to);
    DWORD e = GetLastError();
    LONG s = last_status();
    printf("held (%ls) variant %d: %s error=%lu status=0x%08lx\n", what, variant, ok ? "ok" : "FAILED", ok ? 0 : e, ok ? 0 : (unsigned long)s);
    CloseHandle(h);
    wipe(from);
    wipe(to);
}

int wmain(int argc, wchar_t **argv)
{
    if (argc < 4) return 2;
    const wchar_t *root = argv[1];
    int n = _wtoi(argv[2]), variant = _wtoi(argv[3]);
    last_status = (LastStatus)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetLastNtStatus");
    CreateDirectoryW(root, NULL);

    if (variant < 0)
    {
        for (int v = 0; v < 8; ++v)
        {
            held(root, v, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, L"file, share all", 0);
            held(root, v, FILE_SHARE_READ, L"file, share read", 0);
            held(root, v, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, L"directory, share all", 1);
            held(root, v, FILE_SHARE_READ, L"directory, share read", 1);
        }
        return 0;
    }

    LARGE_INTEGER freq; QueryPerformanceFrequency(&freq);
    int failures = 0;
    for (int i = 0; i < n; ++i)
    {
        wchar_t table[1024], from[1024], to[1024];
        swprintf(table, 1024, L"%ls/t%d_%d", root, variant, i);
        CreateDirectoryW(table, NULL);
        swprintf(from, 1024, L"%ls/tmp_insert_all_1_1_0", table);
        swprintf(to, 1024, L"%ls/all_1_1_0", table);
        fill(from);
        if (!do_rename(variant, from, to))
        {
            DWORD e = GetLastError();
            LONG s = last_status();
            LARGE_INTEGER t0, t1; QueryPerformanceCounter(&t0);
            printf("iteration %d variant %d: error=%lu status=0x%08lx;", i, variant, e, (unsigned long)s);
            int tries = 0;
            DWORD seen = e;
            while (!do_rename(variant, from, to))
            {
                DWORD e2 = GetLastError();
                if (e2 != seen) { printf(" then error=%lu status=0x%08lx;", e2, (unsigned long)last_status()); seen = e2; }
                if (++tries > 20000) break;
                Sleep(1);
            }
            QueryPerformanceCounter(&t1);
            printf(" succeeded after %d retries, %.1f ms\n", tries, 1000.0 * (t1.QuadPart - t0.QuadPart) / freq.QuadPart);
            fflush(stdout);
            ++failures;
        }
        wipe(to);
        RemoveDirectoryW(table);
    }
    printf("variant %d: %d of %d renames failed at first\n", variant, failures, n);
    return 0;
}
