#!/usr/bin/env python3
"""Self-contained checks of the chdb-core Windows wheel on "ordinary" Windows machines.

Needs only the installed chdb-core wheel and the Python standard library. Prints one line per
check, starting with PASS, FAIL, WARN or INFO, and exits 1 if any check FAILed.

  python win_risk_check.py all [--base DIR] [--scanner {none,nodelete,shareall}] [--deep N]
  python win_risk_check.py env

WARN marks a behaviour that is a known platform limitation (for example a path longer than
MAX_PATH with LongPathsEnabled=0) and that chDB reports as a clean error, without data loss.

Simulation-only switches (used under Wine, where privileges are not enforced):
  --hook symlink   make CreateSymbolicLinkW fail with ERROR_PRIVILEGE_NOT_HELD (non-admin)
  --hook hardlink  make CreateHardLinkW fail with ERROR_INVALID_FUNCTION (FAT32/exFAT)
They patch the import table of _chdb.pyd in the child processes.
"""

import argparse
import json
import os
import platform
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback

IS_WIN = sys.platform == "win32"
HERE = os.path.abspath(__file__)
RESULTS = []
LONG_COL = "a_rather_long_column_name_to_measure_the_path_length_of_wide_parts_" + "x" * 40


def emit(status, name, detail=""):
    line = f"{status} {name}" + (f": {detail}" if detail else "")
    print(line, flush=True)
    RESULTS.append({"status": status, "name": name, "detail": detail})


def short(exc, limit=400):
    s = f"{type(exc).__name__}: {exc}"
    s = " ".join(s.split())
    return s[:limit]


# --------------------------------------------------------------------------------------------
# Windows helpers (ctypes only)
# --------------------------------------------------------------------------------------------

def win_env_info():
    info = {}
    info["python"] = sys.version.split()[0]
    info["executable"] = sys.executable
    info["platform"] = platform.platform()
    info["machine"] = platform.machine()
    info["cpu_count"] = os.cpu_count()
    info["cwd"] = os.getcwd()
    info["TEMP"] = os.environ.get("TEMP")
    info["TMP"] = os.environ.get("TMP")
    info["USERPROFILE"] = os.environ.get("USERPROFILE")
    info["TZ"] = os.environ.get("TZ")
    info["filesystem_encoding"] = sys.getfilesystemencoding()
    info["store_python"] = "WindowsApps" in sys.executable
    info["conda"] = os.path.exists(os.path.join(sys.prefix, "conda-meta"))
    if not IS_WIN:
        return info
    import ctypes
    import winreg
    k32 = ctypes.windll.kernel32
    info["acp"] = k32.GetACP()
    info["oemcp"] = k32.GetOEMCP()
    try:
        v = sys.getwindowsversion()
        info["windows_version"] = f"{v.major}.{v.minor}.{v.build} product_type={v.product_type}"
    except Exception:
        pass
    try:
        info["is_admin"] = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception as e:
        info["is_admin"] = f"? {e}"
    try:
        buf = ctypes.create_unicode_buffer(256)
        size = ctypes.c_ulong(256)
        ctypes.windll.advapi32.GetUserNameW(buf, ctypes.byref(size))
        info["user"] = buf.value
    except Exception:
        pass

    def reg(root, key, name):
        try:
            with winreg.OpenKey(root, key) as h:
                return winreg.QueryValueEx(h, name)[0]
        except OSError:
            return None

    info["LongPathsEnabled"] = reg(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\FileSystem", "LongPathsEnabled")
    info["DeveloperMode"] = reg(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock", "AllowDevelopmentWithoutDevLicense")
    info["ProductName"] = reg(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName")
    info["DisplayVersion"] = reg(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "DisplayVersion")
    info["UBR"] = reg(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR")
    try:
        ntdll = ctypes.WinDLL("ntdll")
        ntdll.RtlAreLongPathsEnabled.restype = ctypes.c_ubyte
        info["RtlAreLongPathsEnabled"] = bool(ntdll.RtlAreLongPathsEnabled())
    except Exception:
        info["RtlAreLongPathsEnabled"] = None

    class DTZI(ctypes.Structure):
        _fields_ = [("Bias", ctypes.c_long), ("StandardName", ctypes.c_wchar * 32), ("StandardDate", ctypes.c_ushort * 8),
                    ("StandardBias", ctypes.c_long), ("DaylightName", ctypes.c_wchar * 32), ("DaylightDate", ctypes.c_ushort * 8),
                    ("DaylightBias", ctypes.c_long), ("TimeZoneKeyName", ctypes.c_wchar * 128), ("DynamicDaylightTimeDisabled", ctypes.c_ubyte)]
    tz = DTZI()
    if k32.GetDynamicTimeZoneInformation(ctypes.byref(tz)) != 0xFFFFFFFF:
        info["windows_time_zone"] = tz.TimeZoneKeyName
    info["icu_dll"] = os.path.exists(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "icu.dll"))
    return info


def can_create_symlink(directory):
    target = os.path.join(directory, "symlink_probe_target")
    link = os.path.join(directory, "symlink_probe_link")
    os.makedirs(target, exist_ok=True)
    try:
        os.symlink(target, link, target_is_directory=True)
        os.rmdir(link)
        return True, ""
    except OSError as e:
        return False, short(e)
    finally:
        shutil.rmtree(target, ignore_errors=True)


def volume_info(path):
    """File system name of the volume holding `path`."""
    if not IS_WIN:
        return None
    import ctypes
    root = ctypes.create_unicode_buffer(1024)
    if not ctypes.windll.kernel32.GetVolumePathNameW(os.path.abspath(path), root, 1024):
        return None
    fs_name = ctypes.create_unicode_buffer(64)
    flags = ctypes.c_ulong(0)
    ok = ctypes.windll.kernel32.GetVolumeInformationW(root.value, None, 0, None, None, ctypes.byref(flags), fs_name, 64)
    return f"{root.value} {fs_name.value if ok else '?'} flags=0x{flags.value:x}"


def iat_hook(module_name, dll_name, func_name, error_code):
    """Point the import of `func_name` in `module_name` at a stub that fails with `error_code`.
    Returns the address of a 64-bit call counter."""
    import ctypes
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.GetModuleHandleW.restype = ctypes.c_void_p
    k32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    k32.GetProcAddress.restype = ctypes.c_void_p
    k32.GetProcAddress.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    k32.VirtualAlloc.restype = ctypes.c_void_p
    k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
    k32.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]

    base = k32.GetModuleHandleW(module_name)
    if not base:
        raise RuntimeError(f"{module_name} is not loaded")
    set_last_error = k32.GetProcAddress(k32.GetModuleHandleW("kernel32.dll"), b"SetLastError")

    mem = k32.VirtualAlloc(None, 4096, 0x3000, 0x40)  # MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE
    counter = mem + 2048
    code = (b"\x48\xB8" + struct.pack("<Q", counter)      # mov rax, counter
            + b"\xF0\x48\xFF\x00"                          # lock inc qword [rax]
            + b"\x48\x83\xEC\x28"                          # sub rsp, 0x28
            + b"\xB9" + struct.pack("<I", error_code)      # mov ecx, error_code
            + b"\x48\xB8" + struct.pack("<Q", set_last_error)  # mov rax, SetLastError
            + b"\xFF\xD0"                                  # call rax
            + b"\x48\x83\xC4\x28"                          # add rsp, 0x28
            + b"\x31\xC0"                                  # xor eax, eax
            + b"\xC3")                                     # ret
    ctypes.memmove(mem, code, len(code))

    def u16(off):
        return ctypes.c_uint16.from_address(base + off).value

    def u32(off):
        return ctypes.c_uint32.from_address(base + off).value

    def u64(off):
        return ctypes.c_uint64.from_address(base + off).value

    nt = u32(0x3C)
    opt = nt + 24
    if u16(opt) != 0x20B:
        raise RuntimeError("not PE32+")
    imports_rva = u32(opt + 0x70 + 8)
    patched = 0
    desc = imports_rva
    while True:
        oft, _, _, name_rva, ft = (u32(desc + 4 * i) for i in range(5))
        if name_rva == 0:
            break
        if ctypes.string_at(base + name_rva).decode().lower() == dll_name.lower():
            i = 0
            while True:
                thunk = u64((oft or ft) + 8 * i)
                if thunk == 0:
                    break
                if not thunk & (1 << 63):
                    if ctypes.string_at(base + (thunk & 0x7FFFFFFF) + 2).decode() == func_name:
                        slot = base + ft + 8 * i
                        old = wintypes.DWORD(0)
                        k32.VirtualProtect(slot, 8, 0x04, ctypes.byref(old))
                        ctypes.c_uint64.from_address(slot).value = mem
                        k32.VirtualProtect(slot, 8, old.value, ctypes.byref(old))
                        patched += 1
                i += 1
        desc += 20
    if not patched:
        raise RuntimeError(f"{dll_name}!{func_name} is not imported by {module_name}")
    return counter


def hook_count(counter):
    import ctypes
    return ctypes.c_uint64.from_address(counter).value


def apply_hooks(hooks):
    counters = {}
    for h in hooks:
        if h == "symlink":
            counters[h] = iat_hook("_chdb.pyd", "KERNEL32.dll", "CreateSymbolicLinkW", 1314)
        elif h == "hardlink":
            counters[h] = iat_hook("_chdb.pyd", "KERNEL32.dll", "CreateHardLinkW", 1)
    return counters


def tree_stats(root):
    """Longest absolute path, its relative tail, the number of reparse points (symlinks)."""
    longest, longest_path, reparse, files = 0, "", 0, 0
    longest_ns, longest_ns_path = 0, ""
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            p = os.path.join(dirpath, name)
            files += 1
            if os.path.islink(p) or (IS_WIN and _is_reparse(p)):
                reparse += 1
            if len(p) > longest:
                longest, longest_path = len(p), p
            if len(p) > longest_ns and os.sep + "shadow" + os.sep not in p:
                longest_ns, longest_ns_path = len(p), p
    rel = os.path.relpath(longest_path, root) if longest_path else ""
    rel_ns = os.path.relpath(longest_ns_path, root) if longest_ns_path else ""
    return {"longest": longest, "longest_rel_len": len(rel), "longest_rel": rel, "reparse_points": reparse, "entries": files,
            "longest_noshadow_rel_len": len(rel_ns), "longest_noshadow_rel": rel_ns}


def _is_reparse(p):
    try:
        st = os.lstat(p)
        return bool(getattr(st, "st_file_attributes", 0) & 0x400)
    except OSError:
        return False


# --------------------------------------------------------------------------------------------
# Child phases: each runs in its own process (a "restart" between phases)
# --------------------------------------------------------------------------------------------

def child_main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("phase")
    ap.add_argument("path")
    ap.add_argument("--hook", action="append", default=[])
    ap.add_argument("--keeper", type=int, default=1)
    ap.add_argument("--light", type=int, default=0)
    a = ap.parse_args(argv)
    out = {"phase": a.phase, "errors": [], "ok": []}
    try:
        import chdb
        counters = apply_hooks(a.hook) if IS_WIN else {}
        fn = {"create": phase_create, "verify": phase_verify, "verify2": phase_verify2}[a.phase]
        fn(chdb, a, out)
        out["hook_calls"] = {k: hook_count(v) for k, v in counters.items()}
    except BaseException as e:  # noqa: BLE001
        out["fatal"] = short(e, 2000)
        out["trace"] = traceback.format_exc()[-3000:]
    print("@@RESULT " + json.dumps(out), flush=True)
    os._exit(0)


def conn_str(a):
    return a.path + ("?embedded_keeper=1" if a.keeper else "")


def step(out, conn, name, sql, fmt="TSV"):
    try:
        r = str(conn.query(sql, fmt)).strip()
        out["ok"].append(name)
        return r
    except Exception as e:  # noqa: BLE001
        out["errors"].append(f"{name}: {short(e, 600)}")
        return None


def checksum(conn, out, table, name):
    r = step(out, conn, name, f"SELECT count(), sum(cityHash64(id, s)) FROM {table}")
    return r


def phase_create(chdb, a, out):
    conn = chdb.connect(conn_str(a))
    s = lambda name, sql: step(out, conn, name, sql)  # noqa: E731
    s("create_t1", f"CREATE TABLE t1 (id UInt64, s String, `{LONG_COL}` Nullable(String), tup Tuple(a UInt32, b String), "
      f"arr Array(LowCardinality(String)), m Map(String, UInt64)) ENGINE = MergeTree ORDER BY id "
      f"SETTINGS min_bytes_for_wide_part = 0, min_rows_for_wide_part = 0, old_parts_lifetime = 1")
    for i in range(5):
        s(f"insert_t1_{i}", f"INSERT INTO t1 SELECT number + {i * 1000}, toString(number), repeat('y', 10), (number, 'b'), "
          f"['a', 'b'], map('k', number) FROM numbers(1000)")
    s("optimize_final", "OPTIMIZE TABLE t1 FINAL")
    s("alter_update_mutation", "ALTER TABLE t1 UPDATE s = concat(s, '_u') WHERE id % 2 = 0 SETTINGS mutations_sync = 2")
    if not a.light:
        s("alter_add_column", "ALTER TABLE t1 ADD COLUMN c2 UInt8 DEFAULT 7")
        s("alter_materialize_column", "ALTER TABLE t1 MATERIALIZE COLUMN c2 SETTINGS mutations_sync = 2")
        s("lightweight_delete", "DELETE FROM t1 WHERE id < 10")
        s("alter_drop_column", "ALTER TABLE t1 DROP COLUMN arr SETTINGS mutations_sync = 2")
        s("freeze", "ALTER TABLE t1 FREEZE")
        s("detach_partition", "ALTER TABLE t1 DETACH PARTITION tuple()")
        s("attach_partition", "ALTER TABLE t1 ATTACH PARTITION tuple()")
        s("create_t2", "CREATE TABLE t2 AS t1")
        s("insert_t2", "INSERT INTO t2 SELECT * FROM t1 LIMIT 100")
        s("replace_partition_from", "ALTER TABLE t2 REPLACE PARTITION tuple() FROM t1")
        s("delete_t2", "DELETE FROM t2 WHERE id >= 100")
        before = (checksum(conn, out, "t1", "sum_t1_before_exchange"), checksum(conn, out, "t2", "sum_t2_before_exchange"))
        s("exchange", "EXCHANGE TABLES t1 AND t2")
        after = (checksum(conn, out, "t2", "sum_t2_after_exchange"), checksum(conn, out, "t1", "sum_t1_after_exchange"))
        if before != after:
            out["errors"].append(f"exchange_result: before={before} after(swapped)={after}")
        s("exchange_back", "EXCHANGE TABLES t1 AND t2")
        s("rename_table", "RENAME TABLE t2 TO t2r")
        s("create_db2", "CREATE DATABASE db2")
        s("create_db2_x", "CREATE TABLE db2.x (k UInt64) ENGINE = MergeTree ORDER BY k")
        s("insert_db2_x", "INSERT INTO db2.x SELECT number FROM numbers(777)")
        s("rename_db2_x", "RENAME TABLE db2.x TO db2.y")
        for eng in ("Log", "TinyLog", "StripeLog"):
            s(f"create_{eng}", f"CREATE TABLE db2.{eng.lower()} (k UInt64, v String) ENGINE = {eng}")
            s(f"insert_{eng}", f"INSERT INTO db2.{eng.lower()} SELECT number, toString(number) FROM numbers(321)")
        s("create_db_ordinary", "CREATE DATABASE dbo ENGINE = Ordinary SETTINGS allow_deprecated_database_ordinary = 1")
        s("create_dbo_t", "CREATE TABLE dbo.t (k UInt64) ENGINE = MergeTree ORDER BY k")
        s("insert_dbo_t", "INSERT INTO dbo.t SELECT number FROM numbers(55)")
    if a.keeper:
        s("create_keepermap", "CREATE TABLE km (k String, v UInt64) ENGINE = KeeperMap('/risk_km') PRIMARY KEY k")
        s("insert_keepermap", "INSERT INTO km SELECT toString(number), number FROM numbers(100)")
    out["t1"] = checksum(conn, out, "t1", "sum_t1")
    out["parts_t1"] = step(out, conn, "parts_t1", "SELECT count() FROM system.parts WHERE table = 't1' AND active")
    out["t1_path"] = step(out, conn, "t1_path", "SELECT data_paths[1] FROM system.tables WHERE database = currentDatabase() AND name = 't1'")
    if not a.light:
        out["t2r"] = step(out, conn, "sum_t2r", "SELECT count() FROM t2r")
        out["db2_y"] = step(out, conn, "sum_db2_y", "SELECT count() FROM db2.y")
        out["db2_logs"] = step(out, conn, "sum_db2_logs", "SELECT (SELECT count() FROM db2.log) + (SELECT count() FROM db2.tinylog) + (SELECT count() FROM db2.stripelog)")
        out["dbo_t"] = step(out, conn, "sum_dbo_t", "SELECT count() FROM dbo.t")
    if a.keeper:
        out["km"] = step(out, conn, "sum_km", "SELECT count(), sum(v) FROM km")
    conn.close()
    out["tree"] = tree_stats(a.path)


def phase_verify(chdb, a, out):
    conn = chdb.connect(conn_str(a))
    s = lambda name, sql: step(out, conn, name, sql)  # noqa: E731
    out["t1"] = checksum(conn, out, "t1", "sum_t1")
    if not a.light:
        out["t2r"] = s("sum_t2r", "SELECT count() FROM t2r")
        out["db2_y"] = s("sum_db2_y", "SELECT count() FROM db2.y")
        out["db2_logs"] = s("sum_db2_logs", "SELECT (SELECT count() FROM db2.log) + (SELECT count() FROM db2.tinylog) + (SELECT count() FROM db2.stripelog)")
        out["dbo_t"] = s("sum_dbo_t", "SELECT count() FROM dbo.t")
        s("insert_after_restart", "INSERT INTO t1 (id, s) SELECT number + 100000, 'r' FROM numbers(10)")
        s("mutation_after_restart", "ALTER TABLE t1 DELETE WHERE id = 100001 SETTINGS mutations_sync = 2")
        s("drop_t2r", "DROP TABLE t2r SYNC")
        s("drop_db2", "DROP DATABASE db2 SYNC")
        s("drop_dbo", "DROP DATABASE dbo SYNC")
        s("detach_t1", "DETACH TABLE t1")
        s("attach_t1", "ATTACH TABLE t1")
        out["t1_after"] = checksum(conn, out, "t1", "sum_t1_after")
    if a.keeper:
        out["km"] = s("sum_km", "SELECT count(), sum(v) FROM km")
        s("insert_keepermap_2", "INSERT INTO km VALUES ('extra', 1000)")
    conn.close()


def phase_verify2(chdb, a, out):
    conn = chdb.connect(conn_str(a))
    s = lambda name, sql: step(out, conn, name, sql)  # noqa: E731
    out["t1"] = checksum(conn, out, "t1", "sum_t1")
    out["tables"] = s("list_tables", "SELECT arrayStringConcat(groupArray(database || '.' || name), ',') FROM "
                      "(SELECT database, name FROM system.tables WHERE database NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema') ORDER BY database, name)")
    if a.keeper:
        out["km"] = s("sum_km", "SELECT count(), sum(v) FROM km")
        s("drop_keepermap", "DROP TABLE km SYNC")
    s("drop_t1", "DROP TABLE t1 SYNC")
    conn.close()
    out["tree"] = tree_stats(a.path)


def run_child(phase, path, extra, env=None, timeout=900):
    cmd = [sys.executable, HERE, "child", phase, path] + extra
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return {"fatal": f"timeout after {timeout}s", "errors": [], "ok": []}
    for line in p.stdout.splitlines():
        if line.startswith("@@RESULT "):
            r = json.loads(line[len("@@RESULT "):])
            r["seconds"] = round(time.time() - t0, 1)
            r["rc"] = p.returncode
            return r
    return {"fatal": f"no result, rc={p.returncode} (0x{p.returncode & 0xFFFFFFFF:08X}), stderr tail: {p.stderr[-1500:]!r}",
            "errors": [], "ok": []}


# --------------------------------------------------------------------------------------------
# Checks run by the parent
# --------------------------------------------------------------------------------------------

def check_persistent(label, path, hooks=(), keeper=True, light=False, env=None, long_paths_expected_ok=True):
    """Create, restart, verify, drop: three processes on the same path."""
    extra = sum((["--hook", h] for h in hooks), []) + ["--keeper", "1" if keeper else "0", "--light", "1" if light else "0"]
    name = f"persist[{label}]"
    c = run_child("create", path, extra, env=env)
    tree = c.get("tree", {})
    emit("INFO", f"{name}.paths", f"base_len={len(path)} longest={tree.get('longest')} rel_len={tree.get('longest_rel_len')} "
         f"reparse_points={tree.get('reparse_points')} entries={tree.get('entries')} longest_rel={tree.get('longest_rel')} "
         f"longest_without_shadow_rel_len={tree.get('longest_noshadow_rel_len')} ({tree.get('longest_noshadow_rel')})")
    if c.get("hook_calls"):
        emit("INFO", f"{name}.hook_calls", json.dumps(c["hook_calls"]))
    v = run_child("verify", path, extra, env=env) if not c.get("fatal") else {"fatal": "skipped", "errors": [], "ok": []}
    v2 = run_child("verify2", path, extra, env=env) if not v.get("fatal") else {"fatal": "skipped", "errors": [], "ok": []}

    problems = []
    for ph, r in (("create", c), ("verify", v), ("verify2", v2)):
        if r.get("fatal"):
            problems.append(f"{ph} fatal: {r['fatal']}")
        problems += [f"{ph}: {e}" for e in r.get("errors", [])]
    # Data survives the restarts.
    if not c.get("fatal") and not v.get("fatal"):
        if c.get("t1") != v.get("t1"):
            problems.append(f"t1 changed across restart: {c.get('t1')} -> {v.get('t1')}")
        for key in ("t2r", "db2_y", "db2_logs", "dbo_t", "km"):
            if key in c and c.get(key) != v.get(key):
                problems.append(f"{key} changed across restart: {c.get(key)} -> {v.get(key)}")
    if not v.get("fatal") and not v2.get("fatal") and not light:
        if v.get("t1_after") != v2.get("t1"):
            problems.append(f"t1 changed across 2nd restart: {v.get('t1_after')} -> {v2.get('t1')}")
        tables = v2.get("tables") or ""
        for gone in ("t2r", "db2.", "dbo."):
            if gone in tables:
                problems.append(f"dropped object still listed after restart: {tables}")
                break
    # What a drop leaves on disk.
    t2 = v2.get("tree", {})
    if t2:
        leftover = []
        store = os.path.join(path, "store")
        for dirpath, dirnames, filenames in os.walk(store):
            if any(f.endswith((".bin", ".cmrk2", ".mrk2", ".idx")) for f in filenames):
                leftover.append(os.path.relpath(dirpath, path))
        if leftover:
            emit("WARN", f"{name}.leftover_data", f"{len(leftover)} part directories left in store/ after DROP ... SYNC, e.g. {leftover[:3]}")
    if problems:
        # With LongPathsEnabled=0, a base this long makes the files of a part longer than MAX_PATH: a clean error is
        # the expected outcome there, a crashed process is not.
        expected_overflow = not long_paths_expected_ok and len(path) + 110 > 259
        crashed = any(str(r.get("fatal", "")).startswith(("no result", "timeout")) for r in (c, v, v2))
        status = "WARN" if (expected_overflow and not crashed) else "FAIL"
        emit(status, name, ("[expected: over MAX_PATH with LongPathsEnabled=0] " if status == "WARN" else "") + " | ".join(problems)[:4000])
    else:
        emit("PASS", name, f"create {c.get('seconds')}s, verify {v.get('seconds')}s, verify2 {v2.get('seconds')}s, t1={c.get('t1')}")
    return c, v, v2


def check_basic():
    try:
        t0 = time.time()
        import chdb
        emit("INFO", "import_seconds", f"{time.time() - t0:.1f}")
        r = str(chdb.query("SELECT 'ok', version(), timezone(), getSetting('max_threads')", "TSV")).strip()
        emit("PASS", "import_and_query", r)
        return r.split("\t")
    except Exception as e:  # noqa: BLE001
        emit("FAIL", "import_and_query", short(e))
        return None


def check_sleep_and_idle_cpu():
    """SELECT sleep(1) must wait, and an idle engine must not keep a core busy."""
    try:
        import chdb
        t = time.perf_counter()
        chdb.query("SELECT sleep(1)")
        dt = time.perf_counter() - t
        emit("PASS" if dt >= 0.9 else "FAIL", "engine.sleep_waits", f"SELECT sleep(1) took {dt:.3f} s")
        chdb.query("SELECT count() FROM numbers(1000000)")
        c0, w0 = time.process_time(), time.perf_counter()
        time.sleep(5)
        cpu, wall = time.process_time() - c0, time.perf_counter() - w0
        emit("PASS" if cpu < 0.5 else "FAIL", "engine.idle_cpu", f"{cpu:.2f} s of CPU in {wall:.1f} s idle")
    except Exception as e:  # noqa: BLE001
        emit("FAIL", "engine.sleep_waits", short(e))


def check_timezone(basic, info):
    if not basic:
        return
    tz = basic[2]
    wtz = info.get("windows_time_zone")
    if os.environ.get("TZ"):
        emit("INFO", "timezone", f"TZ env set to {os.environ['TZ']!r}; chdb timezone()={tz}")
        return
    if wtz and wtz not in ("UTC", "Coordinated Universal Time") and tz in ("UTC", "Etc/UTC"):
        emit("WARN", "timezone", f"Windows zone {wtz!r} but chdb timezone() is {tz}")
    else:
        emit("PASS", "timezone", f"Windows zone {wtz!r} -> chdb {tz} (icu.dll present: {info.get('icu_dll')})")


def check_nonascii_files(base):
    import chdb
    d = os.path.join(base, "файлы 数据 ü")
    os.makedirs(d, exist_ok=True)
    csv = os.path.join(d, "表 1.csv")
    with open(csv, "w", encoding="utf-8") as f:
        for i in range(100):
            f.write(f"{i},名字{i}\n")
    fwd = d.replace("\\", "/")
    tests = [
        ("file_read", f"SELECT count(), sum(c1) FROM file('{fwd}/表 1.csv', 'CSV')", "100\t4950"),
        ("file_glob", f"SELECT count() FROM file('{fwd}/*.csv', 'CSV')", "100"),
        ("file_write_parquet", f"INSERT INTO FUNCTION file('{fwd}/输出.parquet', 'Parquet') SELECT number AS n, toString(number) AS s FROM numbers(10)", ""),
        ("file_read_parquet", f"SELECT sum(n) FROM file('{fwd}/输出.parquet', 'Parquet')", "45"),
        ("file_virtual_path", f"SELECT DISTINCT _path FROM file('{fwd}/表 1.csv', 'CSV')", None),
        ("filesystem_tf", f"SELECT count() FROM filesystem('{fwd}') WHERE type = 'regular'", None),
        ("filesystem_content", f"SELECT length(content) > 0 FROM filesystem('{fwd}') WHERE name = '表 1.csv'", "1"),
    ]
    sess = chdb.session.Session()
    for name, sql, expect in tests:
        try:
            r = str(sess.query(sql, "TSV")).strip()
            if expect is not None and r != expect:
                emit("FAIL", f"nonascii.{name}", f"got {r!r}, expected {expect!r}")
            elif name == "file_virtual_path" and "表 1.csv" not in r:
                emit("FAIL", f"nonascii.{name}", f"_path mangled: {r!r}")
            else:
                emit("PASS", f"nonascii.{name}", r[:200])
        except Exception as e:  # noqa: BLE001
            emit("FAIL", f"nonascii.{name}", short(e))
    try:
        sess.close()
    except Exception:
        pass


def check_spill_and_memory_session():
    """External sort/aggregation spill into the temporary directory, on the default (:memory:) path."""
    import chdb
    try:
        r = str(chdb.query("SELECT number FROM numbers(3000000) ORDER BY number DESC LIMIT 1 "
                           "SETTINGS max_bytes_before_external_sort = 1000000, max_bytes_ratio_before_external_sort = 0", "TSV")).strip()
        emit("PASS" if r == "2999999" else "FAIL", "spill.external_sort", r)
    except Exception as e:  # noqa: BLE001
        emit("FAIL", "spill.external_sort", short(e))
    try:
        r = str(chdb.query("SELECT count() FROM (SELECT number % 500000 AS k, count() FROM numbers(2000000) GROUP BY k) "
                           "SETTINGS max_bytes_before_external_group_by = 1000000, max_bytes_ratio_before_external_group_by = 0", "TSV")).strip()
        emit("PASS" if r == "500000" else "FAIL", "spill.external_group_by", r)
    except Exception as e:  # noqa: BLE001
        emit("FAIL", "spill.external_group_by", short(e))
    try:
        sess = chdb.session.Session()
        sess.query("CREATE TABLE m (k UInt64) ENGINE = MergeTree ORDER BY k")
        sess.query("INSERT INTO m SELECT number FROM numbers(1000)")
        r = str(sess.query("SELECT count() FROM m", "TSV")).strip()
        sess.close()
        emit("PASS" if r == "1000" else "FAIL", "memory_session_mergetree", r)
    except Exception as e:  # noqa: BLE001
        emit("FAIL", "memory_session_mergetree", short(e))


def check_resources(basic):
    if not basic:
        return
    import chdb
    try:
        mem = str(chdb.query("SELECT value FROM system.server_settings WHERE name = 'max_server_memory_usage'", "TSV")).strip()
    except Exception as e:  # noqa: BLE001
        mem = short(e)
    emit("INFO", "resources", f"os.cpu_count={os.cpu_count()} chdb max_threads={basic[3]} max_server_memory_usage={mem}")


# --- the scanner: something (antivirus, indexer, backup, sync client) opens chDB's files --------

SCANNER_CODE = r"""
import ctypes, os, random, sys, time
from ctypes import wintypes
k = ctypes.WinDLL('kernel32', use_last_error=True)
k.CreateFileW.restype = wintypes.HANDLE
k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
INVALID = wintypes.HANDLE(-1).value
root, stop, mode = sys.argv[1], sys.argv[2], sys.argv[3]
# nodelete: like a backup agent, a sync client or a third-party scanner that does not share delete access.
# shareall: like Defender or the search indexer, which share everything but still keep the file open.
share = 1 | 2 | (4 if mode == 'shareall' else 0)
opened = 0
while not os.path.exists(stop):
    files = []
    for dp, dn, fn in os.walk(root):
        for f in fn:
            p = os.path.join(dp, f)
            try:
                files.append((os.stat(p).st_mtime, p))
            except OSError:
                pass
    # A scanner looks at what was just written.
    files.sort(reverse=True)
    held = []
    for _, f in files[:200]:
        h = k.CreateFileW(f, 0x80000000, share, None, 3, 0x80, None)
        if h and h != INVALID:
            held.append(h)
            opened += 1
    time.sleep(random.uniform(0.2, 0.8))
    for h in held:
        k.CloseHandle(h)
    time.sleep(random.uniform(0.0, 0.03))
print('opened', opened, flush=True)
"""


def check_scanner(base, mode, rounds=20):
    """Run inserts, merges, mutations, part removal and DROP while another process keeps opening the files."""
    import chdb
    path = os.path.join(base, f"scan_{mode}")
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)
    stop = os.path.join(base, f"scan_{mode}.stop")
    if os.path.exists(stop):
        os.remove(stop)
    code_file = os.path.join(base, "scanner_child.py")
    with open(code_file, "w", encoding="utf-8") as f:
        f.write(SCANNER_CODE)
    scanner = subprocess.Popen([sys.executable, code_file, path, stop, mode], stdout=subprocess.PIPE, text=True)
    errors = []
    slowest = {}
    t0 = time.time()
    conn = None
    try:
        conn = chdb.connect(path)
        conn.query("CREATE TABLE s (id UInt64, v String) ENGINE = MergeTree ORDER BY id "
                   "SETTINGS min_bytes_for_wide_part = 0, old_parts_lifetime = 1, cleanup_delay_period = 1, "
                   "max_cleanup_delay_period = 1, cleanup_delay_period_random_add = 0")
        expected = 0
        for r in range(rounds):
            for op, sql in (
                ("insert", f"INSERT INTO s SELECT number + {r * 10000}, toString(number) FROM numbers(2000)"),
                ("optimize", "OPTIMIZE TABLE s FINAL"),
                ("mutation", f"ALTER TABLE s UPDATE v = 'u{r}' WHERE id % 3 = 0 SETTINGS mutations_sync = 2"),
                ("lw_delete", f"DELETE FROM s WHERE id = {r * 10000}"),
                ("tmp_table", f"CREATE TABLE tmp{r} (k UInt64) ENGINE = MergeTree ORDER BY k"),
                ("tmp_insert", f"INSERT INTO tmp{r} SELECT number FROM numbers(100)"),
                ("tmp_drop", f"DROP TABLE tmp{r} SYNC"),
            ):
                t_op = time.time()
                try:
                    conn.query(sql)
                    slowest[op] = max(slowest.get(op, 0.0), round(time.time() - t_op, 2))
                    if op == "insert":
                        expected += 2000
                    if op == "lw_delete":
                        expected -= 1
                except Exception as e:  # noqa: BLE001
                    errors.append(f"round {r} {op}: {short(e, 300)}")
        time.sleep(3)
        got = str(conn.query("SELECT count() FROM s", "TSV")).strip()
    except Exception as e:  # noqa: BLE001
        errors.append(f"setup: {short(e, 500)}")
        got = None
        expected = None
    finally:
        with open(stop, "w") as f:
            f.write("x")
        try:
            out, _ = scanner.communicate(timeout=60)
        except Exception:  # noqa: BLE001
            scanner.kill()
            out = ""
    # After the scanner is gone, the data must be consistent and the stale parts must go away.
    time.sleep(4)
    try:
        active = int(str(conn.query("SELECT count() FROM system.parts WHERE table = 's' AND active", "TSV")).strip())
        on_disk = str(conn.query("SELECT data_paths[1] FROM system.tables WHERE database = currentDatabase() AND name = 's'", "TSV")).strip()
        dirs = [d for d in os.listdir(on_disk) if os.path.isdir(os.path.join(on_disk, d)) and d not in ("detached",)] if os.path.isdir(on_disk) else []
        part_dirs = [d for d in dirs if d.startswith(("all_", "delete_tmp_", "tmp_"))]
        conn.close()
    except Exception as e:  # noqa: BLE001
        errors.append(f"after: {short(e, 300)}")
        active, part_dirs = None, []
    # Restart and check again.
    try:
        conn = chdb.connect(path)
        got2 = str(conn.query("SELECT count() FROM s", "TSV")).strip()
        conn.query("DROP TABLE s SYNC")
        conn.close()
    except Exception as e:  # noqa: BLE001
        got2 = None
        errors.append(f"reopen: {short(e, 300)}")
    summary = (f"mode={mode} {round(time.time() - t0)}s scanner {out.strip()} expected={expected} got={got} after_restart={got2} "
               f"active_parts={active} part_dirs_on_disk={len(part_dirs)} errors={len(errors)} slowest_op_seconds={json.dumps(slowest)}")
    consistent = got is not None and str(expected) == got and got == got2
    if not consistent:
        emit("FAIL", f"scanner[{mode}]", summary + " | " + " | ".join(errors[:8]))
    elif errors:
        emit("WARN", f"scanner[{mode}]", summary + " | queries failed while files were held open: " + " | ".join(errors[:8]))
    else:
        emit("PASS", f"scanner[{mode}]", summary)


def check_held_open(base, mode):
    """Deterministic worst case of the scanner: every file of a table is held open while it is changed and dropped."""
    import ctypes
    from ctypes import wintypes
    import chdb
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    invalid = wintypes.HANDLE(-1).value
    share = 1 | 2 | (4 if mode == "shareall" else 0)
    path = os.path.join(base, f"held_{mode}")
    shutil.rmtree(path, ignore_errors=True)
    notes = []
    held = []

    def hold(directory):
        n = 0
        for dp, dn, fn in os.walk(directory):
            for f in fn:
                h = k.CreateFileW(os.path.join(dp, f), 0x80000000, share, None, 3, 0x80, None)
                if h and h != invalid:
                    held.append(h)
                    n += 1
        return n

    def release():
        while held:
            k.CloseHandle(held.pop())

    def timed(conn, label, sql, limit=30):
        box = {}

        def run():
            try:
                box["r"] = str(conn.query(sql, "TSV")).strip()
            except Exception as e:  # noqa: BLE001
                box["e"] = short(e, 300)
        t = threading.Thread(target=run, daemon=True)
        t0 = time.time()
        t.start()
        t.join(limit)
        dt = round(time.time() - t0, 1)
        if t.is_alive():
            notes.append(f"{label}: still running after {limit}s")
            return t
        notes.append(f"{label}: {'ERROR ' + box['e'] if 'e' in box else 'ok'} ({dt}s)")
        return None

    try:
        conn = chdb.connect(path)
        conn.query("CREATE TABLE h (id UInt64, v String) ENGINE = MergeTree ORDER BY id SETTINGS min_bytes_for_wide_part = 0, "
                   "old_parts_lifetime = 1, cleanup_delay_period = 1, max_cleanup_delay_period = 1, cleanup_delay_period_random_add = 0")
        for i in range(3):
            conn.query(f"INSERT INTO h SELECT number + {i * 1000}, 'x' FROM numbers(1000)")
        table_dir = str(conn.query("SELECT data_paths[1] FROM system.tables WHERE database = currentDatabase() AND name = 'h'", "TSV")).strip()
        notes.append(f"held {hold(table_dir)} files")
        timed(conn, "insert", "INSERT INTO h SELECT number + 5000, 'y' FROM numbers(1000)")
        timed(conn, "optimize_final", "OPTIMIZE TABLE h FINAL")
        timed(conn, "mutation", "ALTER TABLE h UPDATE v = 'z' WHERE id % 2 = 0 SETTINGS mutations_sync = 2")
        timed(conn, "lw_delete", "DELETE FROM h WHERE id < 10")
        time.sleep(3)
        stale = len([d for d in os.listdir(table_dir) if d.startswith(("all_", "delete_tmp_"))])
        active = str(conn.query("SELECT count() FROM system.parts WHERE table = 'h' AND active", "TSV")).strip()
        notes.append(f"while held: active_parts={active} part_dirs={stale}")
        hold(table_dir)
        pending = timed(conn, "drop_sync", "DROP TABLE h SYNC", limit=20)
        release()
        if pending is not None:
            pending.join(60)
            notes.append("drop_sync finished after release" if not pending.is_alive() else "drop_sync STILL running 60s after release")
        time.sleep(3)
        leftover = os.path.isdir(table_dir) and any(os.scandir(table_dir))
        notes.append(f"table dir left after drop: {leftover}")
        conn.close()
        conn = chdb.connect(path)
        r = str(conn.query("SELECT count() FROM system.tables WHERE name = 'h'", "TSV")).strip()
        notes.append(f"after reopen h exists: {r}")
        conn.close()
    except Exception as e:  # noqa: BLE001
        notes.append(f"setup error: {short(e, 300)}")
    finally:
        release()
    text = " | ".join(notes)
    bad = "STILL running" in text or "setup error" in text or "after reopen h exists: 1" in text
    errs = "ERROR" in text or "still running" in text
    emit("FAIL" if bad else ("WARN" if errs else "PASS"), f"held_open[{mode}]", text)


DBCS_NAMES = ["王小明", "张", "张三", "陳大文", "李", "田中", "さくら", "佐藤花子", "김민준", "이"]


def check_dbcs_codec(info):
    """chDB converts some UTF-8 paths through the ANSI code page (libc++ `path(std::string)`), with
    MB_ERR_INVALID_CHARS. Which user names make that conversion fail, per DBCS code page, on this Windows?
    This needs no change of the system locale: the conversion tables of every code page ship with Windows."""
    if not IS_WIN:
        return
    import ctypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    rows = []
    for cp in (936, 950, 932, 949):
        bad = []
        for n in DBCS_NAMES:
            raw = ("C:/Users/" + n + "/AppData/Local/Temp").encode("utf-8")
            r = k.MultiByteToWideChar(cp, 8, raw, len(raw), None, 0)  # MB_ERR_INVALID_CHARS
            if r == 0:
                bad.append(n)
        rows.append(f"cp{cp}: {len(bad)}/{len(DBCS_NAMES)} fail {bad}")
    emit("INFO", "dbcs_codec_probe", "; ".join(rows))
    acp = info.get("acp")
    temp = tempfile.gettempdir()
    raw = temp.replace("\\", "/").encode("utf-8")
    if acp in (932, 936, 949, 950) and k.MultiByteToWideChar(acp, 8, raw, len(raw), None, 0) == 0:
        emit("WARN", "dbcs_temp", f"ACP {acp}: TEMP {temp!r} does not convert; `import chdb` is expected to fail (DiskRoot.cpp)")


def check_import_path_limit():
    import chdb
    p = os.path.abspath(chdb._chdb.__file__) if hasattr(chdb, "_chdb") else ""
    emit("INFO", "module_path", f"len={len(p)} {p} (the pybind11 loader refuses >= 260)")


def all_main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("_cmd")
    ap.add_argument("--base", default=None, help="working directory (default: %%TEMP%%\\chdb risk 测试)")
    ap.add_argument("--scanner", default="nodelete,shareall", help="comma list of none,nodelete,shareall")
    ap.add_argument("--deep", type=int, default=230, help="also run a light persistent check in a directory of about this many chars (0: skip)")
    ap.add_argument("--hook", action="append", default=[], help="simulation: symlink, hardlink")
    ap.add_argument("--skip", default="", help="comma list of checks to skip: persist,nonascii,spill,scanner,deep,keeper")
    ap.add_argument("--names", default="chdb data,王小明/db",
                    help="comma list of data directory names under the base for the persistent check; a CJK name with an odd "
                         "number of characters before a separator is the case that ANSI code page 936 conversions break")
    a = ap.parse_args(argv)
    skip = set(filter(None, a.skip.split(",")))

    info = win_env_info()
    for k in sorted(info):
        emit("INFO", f"env.{k}", str(info[k]))
    base = a.base or os.path.join(tempfile.gettempdir(), "chdb risk 测试")
    base = os.path.abspath(base)
    shutil.rmtree(base, ignore_errors=True)
    os.makedirs(base, exist_ok=True)
    emit("INFO", "env.base", f"{base} (len {len(base)}) volume={volume_info(base)}")
    ok, why = can_create_symlink(base)
    emit("INFO", "env.can_create_symlink", f"{ok} {why}")

    check_dbcs_codec(info)
    basic = check_basic()
    if basic is None:
        return finish()
    check_import_path_limit()
    check_timezone(basic, info)
    check_resources(basic)
    check_sleep_and_idle_cpu()

    long_ok = bool(info.get("RtlAreLongPathsEnabled")) if IS_WIN else True
    if "persist" not in skip:
        for i, n in enumerate(filter(None, a.names.split(","))):
            check_persistent(f"name{i}:{n}", os.path.join(base, *n.split("/")), hooks=a.hook, keeper="keeper" not in skip,
                             long_paths_expected_ok=long_ok)
    if "nonascii" not in skip:
        check_nonascii_files(base)
    if "spill" not in skip:
        check_spill_and_memory_session()
    if "scanner" not in skip and IS_WIN:
        for mode in filter(None, a.scanner.split(",")):
            if mode != "none":
                check_scanner(base, mode)
                check_held_open(base, mode)
    if "deep" not in skip and a.deep:
        # A directory whose own path is about `deep` characters, then the usual layout below it.
        deep = base
        i = 0
        while len(deep) < a.deep - 12:
            deep = os.path.join(deep, f"level_{i:02d}_dir")
            i += 1
        os.makedirs(deep, exist_ok=True)
        check_persistent(f"deep{len(deep)}", os.path.join(deep, "db"), hooks=a.hook, keeper=False, light=True,
                         long_paths_expected_ok=long_ok)
    return finish()


def finish():
    fails = [r for r in RESULTS if r["status"] == "FAIL"]
    warns = [r for r in RESULTS if r["status"] == "WARN"]
    print(f"SUMMARY: {len(fails)} FAIL, {len(warns)} WARN, {sum(r['status'] == 'PASS' for r in RESULTS)} PASS", flush=True)
    out = os.environ.get("RISK_RESULTS_JSON")
    if out:
        with open(out, "w", encoding="utf-8") as f:
            json.dump(RESULTS, f, ensure_ascii=False, indent=1)
    return 1 if fails else 0


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "child":
        return child_main(sys.argv[2:])
    if len(sys.argv) >= 2 and sys.argv[1] == "env":
        for k, v in sorted(win_env_info().items()):
            print(f"INFO env.{k}: {v}")
        return 0
    if len(sys.argv) >= 2 and sys.argv[1] == "all":
        return all_main(sys.argv[1:])
    print(__doc__)
    return 2


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
        sys.stderr.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass
    sys.exit(main())
