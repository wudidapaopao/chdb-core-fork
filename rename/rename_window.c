/* Lab: for some seconds, minutes after boot, every rename of a data part fails with ERROR_INVALID_PARAMETER.
   Rename a directory of small files in a loop, the way DiskLocal::moveDirectory does; when that fails, try every other
   way to rename a directory and a file, and say what each returns.
   usage: rename_window <root> <seconds> <uptime seconds to stop at, or 0> */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

typedef LONG (NTAPI *LastStatus)(void);
typedef LONG (NTAPI *SetInfo)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, ULONG);
typedef BOOLEAN (NTAPI *ToNtPath)(const wchar_t *, UNICODE_STRING *, wchar_t **, void *);
static LastStatus last_status;
static SetInfo nt_set_info;
static ToNtPath to_nt_path;

static const char *now(void)
{
    static char text[64];
    SYSTEMTIME t;
    GetSystemTime(&t);
    snprintf(text, sizeof(text), "%02d:%02d:%02d.%03d up=%.1fs", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds, GetTickCount64() / 1000.0);
    return text;
}

static void write_file(const wchar_t *dir, const wchar_t *name, DWORD size)
{
    static char data[65536];
    wchar_t p[1024];
    swprintf(p, 1024, L"%ls/%ls", dir, name);
    HANDLE h = CreateFileW(p, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("%s cannot create %ls: %lu status 0x%08lx\n", now(), p, GetLastError(), (unsigned long)last_status()); return; }
    DWORD n;
    WriteFile(h, data, size, &n, NULL);
    CloseHandle(h);
}

static const wchar_t *files[] = { L"data.bin", L"data.cmrk4", L"primary.cidx", L"checksums.txt", L"columns.txt", L"count.txt",
    L"serialization.json", L"metadata_version.txt", L"default_compression_codec.txt", L"columns_substreams.txt" };

static void fill(const wchar_t *dir)
{
    if (!CreateDirectoryW(dir, NULL)) printf("%s cannot create directory %ls: %lu status 0x%08lx\n", now(), dir, GetLastError(), (unsigned long)last_status());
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

struct ex_info { DWORD Flags; HANDLE RootDirectory; DWORD FileNameLength; WCHAR FileName[1024]; };

/* klass 3: FileRenameInfo, 22: FileRenameInfoEx, of SetFileInformationByHandle */
static BOOL by_handle(const wchar_t *from, const wchar_t *to, int klass, DWORD flags)
{
    HANDLE h = CreateFileW(from, DELETE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) { printf("open: "); return FALSE; }
    static struct ex_info info;
    memset(&info, 0, sizeof(info));
    info.Flags = flags;
    info.FileNameLength = (DWORD)(wcslen(to) * sizeof(WCHAR));
    wcscpy(info.FileName, to);
    BOOL ok = SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)klass, &info, sizeof(info));
    DWORD e = GetLastError();
    CloseHandle(h);
    SetLastError(e);
    return ok;
}

/* NtSetInformationFile: 10 FileRenameInformation, 65 FileRenameInformationEx; relative: the new name is relative to the
   directory the file is in, so the file system need not open the target directory by its path. */
static LONG native(const wchar_t *from, const wchar_t *to, int klass, DWORD flags, int relative)
{
    HANDLE h = CreateFileW(from, DELETE | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return last_status();
    static struct ex_info info;
    memset(&info, 0, sizeof(info));
    info.Flags = flags;
    if (relative)
        wcscpy(info.FileName, wcsrchr(to, L'/') + 1);
    else
    {
        UNICODE_STRING nt;
        to_nt_path(to, &nt, NULL, NULL);
        memcpy(info.FileName, nt.Buffer, nt.Length);
        info.FileName[nt.Length / 2] = 0;
    }
    info.FileNameLength = (DWORD)(wcslen(info.FileName) * sizeof(WCHAR));
    IO_STATUS_BLOCK io;
    LONG s = nt_set_info(h, &io, &info, sizeof(info), klass);
    CloseHandle(h);
    return s;
}

static int variants_failed[64], variants_run[64];

static void report(int v, const char *what, BOOL ok, DWORD e, LONG s)
{
    ++variants_run[v];
    if (!ok) ++variants_failed[v];
    if (variants_run[v] <= 3)
        printf("    %2d %-60s %s error=%lu status=0x%08lx\n", v, what, ok ? "ok" : "FAILED", ok ? 0 : e, ok ? 0 : (unsigned long)s);
}

static void diagnose(const wchar_t *root, int round)
{
    wchar_t from[1024], to[1024], f[1024], t[1024];
    int v = 0;
#define DIR_CASE(what, slash_from, slash_to, expression) \
    do { \
        swprintf(from, 1024, L"%ls/diag_tmp_%d_%d", root, round, v); swprintf(to, 1024, L"%ls/diag_%d_%d", root, round, v); \
        fill(from); \
        swprintf(f, 1024, slash_from ? L"%ls/" : L"%ls", from); swprintf(t, 1024, slash_to ? L"%ls/" : L"%ls", to); \
        SetLastError(0); BOOL ok = (expression); DWORD e = GetLastError(); LONG s = last_status(); \
        report(v, what, ok, e, s); ++v; wipe(from); wipe(to); \
    } while (0)
#define NT_CASE(what, klass, flags, relative) \
    do { \
        swprintf(from, 1024, L"%ls/diag_tmp_%d_%d", root, round, v); swprintf(to, 1024, L"%ls/diag_%d_%d", root, round, v); \
        fill(from); \
        LONG s = native(from, to, klass, flags, relative); \
        report(v, what, s >= 0, 0, s); ++v; wipe(from); wipe(to); \
    } while (0)
#define FILE_CASE(what, expression) \
    do { \
        swprintf(f, 1024, L"%ls/diag_file_tmp_%d_%d", root, round, v); swprintf(t, 1024, L"%ls/diag_file_%d_%d", root, round, v); \
        { HANDLE h = CreateFileW(f, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); } \
        SetLastError(0); BOOL ok = (expression); DWORD e = GetLastError(); LONG s = last_status(); \
        report(v, what, ok, e, s); ++v; DeleteFileW(f); DeleteFileW(t); \
    } while (0)
    const DWORD all = MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    DIR_CASE("dir MoveFileEx COPY|REPLACE|WRITE_THROUGH, both slashes", 1, 1, MoveFileExW(f, t, all));
    DIR_CASE("dir MoveFileEx COPY|REPLACE|WRITE_THROUGH, no slash", 0, 0, MoveFileExW(f, t, all));
    DIR_CASE("dir MoveFileEx 0, no slash", 0, 0, MoveFileExW(f, t, 0));
    DIR_CASE("dir MoveFileEx 0, both slashes", 1, 1, MoveFileExW(f, t, 0));
    DIR_CASE("dir MoveFileEx REPLACE, no slash", 0, 0, MoveFileExW(f, t, MOVEFILE_REPLACE_EXISTING));
    DIR_CASE("dir MoveFileEx COPY, no slash", 0, 0, MoveFileExW(f, t, MOVEFILE_COPY_ALLOWED));
    DIR_CASE("dir MoveFileEx WRITE_THROUGH, no slash", 0, 0, MoveFileExW(f, t, MOVEFILE_WRITE_THROUGH));
    DIR_CASE("dir FileRenameInfo", 0, 0, by_handle(f, t, 3, 0));
    DIR_CASE("dir FileRenameInfo replace", 0, 0, by_handle(f, t, 3, 1));
    DIR_CASE("dir FileRenameInfoEx 0", 0, 0, by_handle(f, t, 22, 0));
    DIR_CASE("dir FileRenameInfoEx posix", 0, 0, by_handle(f, t, 22, 2));
    DIR_CASE("dir FileRenameInfoEx posix|replace", 0, 0, by_handle(f, t, 22, 3));
    NT_CASE("dir Nt FileRenameInformation full path", 10, 0, 0);
    NT_CASE("dir Nt FileRenameInformation relative", 10, 0, 1);
    NT_CASE("dir Nt FileRenameInformationEx posix|replace full path", 65, 3, 0);
    NT_CASE("dir Nt FileRenameInformationEx posix|replace relative", 65, 3, 1);
    FILE_CASE("file MoveFileEx COPY|REPLACE|WRITE_THROUGH", MoveFileExW(f, t, all));
    FILE_CASE("file MoveFileEx 0", MoveFileExW(f, t, 0));
    FILE_CASE("file FileRenameInfoEx posix|replace", by_handle(f, t, 22, 3));
    /* An empty directory, and one in another place of the disk. */
    {
        swprintf(f, 1024, L"%ls/diag_empty_tmp_%d", root, round); swprintf(t, 1024, L"%ls/diag_empty_%d", root, round);
        CreateDirectoryW(f, NULL);
        SetLastError(0); BOOL ok = MoveFileExW(f, t, 0); DWORD e = GetLastError(); LONG s = last_status();
        report(v, "empty dir MoveFileEx 0", ok, e, s); ++v; RemoveDirectoryW(f); RemoveDirectoryW(t);
    }
    {
        /* Long after its files were written. */
        static int made;
        wchar_t old[1024]; swprintf(old, 1024, L"%ls/old", root); swprintf(t, 1024, L"%ls/old2", root);
        if (!made) { fill(old); made = 1; Sleep(1500); }
        SetLastError(0); BOOL ok = MoveFileExW(old, t, 0); DWORD e = GetLastError(); LONG s = last_status();
        report(v, "dir written 1.5 s ago MoveFileEx 0", ok, e, s); ++v;
        if (ok) MoveFileExW(t, old, 0);
    }
    fflush(stdout);
}

int wmain(int argc, wchar_t **argv)
{
    if (argc < 4) return 2;
    const wchar_t *root = argv[1];
    double seconds = _wtof(argv[2]), stop_uptime = _wtof(argv[3]);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    last_status = (LastStatus)(void *)GetProcAddress(ntdll, "RtlGetLastNtStatus");
    nt_set_info = (SetInfo)(void *)GetProcAddress(ntdll, "NtSetInformationFile");
    to_nt_path = (ToNtPath)(void *)GetProcAddress(ntdll, "RtlDosPathNameToNtPathName_U");
    CreateDirectoryW(root, NULL);
    printf("%s start\n", now()); fflush(stdout);
    ULONGLONG begin = GetTickCount64();
    int n = 0, failures = 0, in_window = 0, rounds = 0;
    char first[64] = "", last[64] = "";
    while ((GetTickCount64() - begin) / 1000.0 < seconds && (stop_uptime == 0 || GetTickCount64() / 1000.0 < stop_uptime))
    {
        wchar_t from[1024], to[1024];
        swprintf(from, 1024, L"%ls/tmp_insert_%d/", root, n);
        swprintf(to, 1024, L"%ls/all_%d/", root, n);
        fill(from);
        BOOL ok = MoveFileExW(from, to, MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        DWORD e = GetLastError(); LONG s = last_status();
        if (!ok)
        {
            strcpy(last, now());
            if (!in_window)
            {
                printf("%s rename %d FAILED error=%lu status=0x%08lx\n", now(), n, e, (unsigned long)s);
                strcpy(first, now());
                in_window = 1;
            }
            ++failures;
            diagnose(root, rounds++);
        }
        else if (in_window)
        {
            printf("%s rename %d works again\n", now(), n); fflush(stdout);
            in_window = 0;
        }
        wipe(from); wipe(to);
        ++n;
        Sleep(5);
    }
    printf("%s end: %d renames, %d failed, first %s, last %s\n", now(), n, failures, first, last);
    for (int v = 0; v < 64; ++v)
        if (variants_run[v]) printf("  variant %d: %d of %d failed\n", v, variants_failed[v], variants_run[v]);
    return 0;
}
