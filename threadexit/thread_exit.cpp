// Which locks does Windows hold while it runs the code of a thread that ends: the callback of a fiber-local
// storage slot, and the destructor of a thread_local object?
#include <windows.h>
#include <cstdio>

static DWORD slot;

static DWORD WINAPI nothing(void *) { return 0; }
static DWORD WINAPI allocates(void *) { DWORD s = FlsAlloc(nullptr); FlsFree(s); return 0; }
static DWORD WINAPI allocatesWithCallback(void *) { DWORD s = FlsAlloc([](void *) {}); FlsFree(s); return 0; }
static DWORD WINAPI loads(void *) { FreeLibrary(LoadLibraryW(L"dbghelp.dll")); return 0; }

static const char * run(DWORD (WINAPI * what)(void *))
{
    HANDLE thread = CreateThread(nullptr, 0, what, nullptr, 0, nullptr);
    const DWORD r = WaitForSingleObject(thread, 2000);
    CloseHandle(thread);
    return r == WAIT_OBJECT_0 ? "runs" : "IS STUCK";
}

static void probe(const char * where)
{
    std::printf("%s: a new thread %s", where, run(nothing));
    std::printf(", one that calls FlsAlloc %s", run(allocates));
    std::printf(", with a callback %s", run(allocatesWithCallback));
    std::printf(", one that loads a DLL %s\n", run(loads));
    std::fflush(stdout);
}

static void WINAPI atExit(void *) { probe("  FLS callback"); }

struct Local { bool on = false; ~Local() { if (on) probe("  thread_local destructor"); } };
static thread_local Local local;

static DWORD WINAPI withSlot(void *) { FlsSetValue(slot, &slot); return 0; }
static DWORD WINAPI withLocal(void *) { local.on = true; return 0; }

static void end(const char * name, DWORD (WINAPI * what)(void *))
{
    std::printf("%s\n", name);
    std::fflush(stdout);
    HANDLE thread = CreateThread(nullptr, 0, what, nullptr, 0, nullptr);
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
}

int main()
{
    slot = FlsAlloc(atExit);
    end("a thread that ends with a value in an FLS slot", withSlot);
    end("a thread that ends with a thread_local object", withLocal);
    return 0;
}
