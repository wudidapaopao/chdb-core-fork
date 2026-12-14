"""Open a directory like platformOpenDirectory does and flush it like platformFDataSync (_commit) does."""
import ctypes, os, sys
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateFileW.restype = wintypes.HANDLE
k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
k32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
INVALID = wintypes.HANDLE(-1).value
d = os.path.join(sys.argv[1], "dirflush probe")
os.makedirs(d, exist_ok=True)
open(os.path.join(d, "f"), "w").close()
for name, access in (("read+write", 0x80000000 | 0x40000000), ("read", 0x80000000)):
    h = k32.CreateFileW(d, access, 7, None, 3, 0x02000000, None)
    if h == INVALID:
        print(f"{sys.argv[1]} {name}: CreateFileW failed, error {ctypes.get_last_error()}")
        continue
    ok = k32.FlushFileBuffers(h)
    err = ctypes.get_last_error()
    print(f"{sys.argv[1]} {name}: FlushFileBuffers {'ok' if ok else f'failed, error {err}'}")
    k32.CloseHandle(h)
