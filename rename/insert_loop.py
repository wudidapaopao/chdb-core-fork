"""Lab: INSERT into fresh MergeTree tables in a loop with libchdb.dll, and report how inserts fail."""
import ctypes, os, sys, time, collections

dll, root, seconds = sys.argv[1], sys.argv[2], float(sys.argv[3])
os.makedirs(root, exist_ok=True)
lib = ctypes.CDLL(os.path.abspath(dll))
lib.chdb_connect.restype = ctypes.POINTER(ctypes.c_void_p)
lib.chdb_connect.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_char_p)]
lib.chdb_query.restype = ctypes.c_void_p
lib.chdb_query.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
lib.chdb_result_error.restype = ctypes.c_char_p
lib.chdb_result_error.argtypes = [ctypes.c_void_p]
lib.chdb_destroy_query_result.argtypes = [ctypes.c_void_p]
args = (ctypes.c_char_p * 2)(b"clickhouse", b"--path=" + os.path.abspath(root).encode())
conn = lib.chdb_connect(2, args)
assert conn


def query(sql):
    r = lib.chdb_query(conn[0], sql.encode(), b"CSV")
    e = lib.chdb_result_error(r)
    e = e.decode("utf-8", "replace") if e else None
    lib.chdb_destroy_query_result(r)
    return e


count, errors, start = 0, collections.Counter(), time.time()
while time.time() - start < seconds:
    t = f"t{count}"
    e = query(f"CREATE TABLE {t} (a UInt64, b String) ENGINE = MergeTree ORDER BY a")
    if e:
        print("create:", e[:300], flush=True)
        errors["create"] += 1
    for i in range(3):
        e = query(f"INSERT INTO {t} SELECT number, toString(number) FROM numbers(10)")
        if e:
            print(f"insert {i}:", e[:400], flush=True)
            errors["insert"] += 1
    e = query(f"OPTIMIZE TABLE {t} FINAL")
    if e:
        print("optimize:", e[:300], flush=True)
        errors["optimize"] += 1
    e = query(f"DROP TABLE {t} SYNC")
    if e:
        print("drop:", e[:300], flush=True)
        errors["drop"] += 1
    count += 1
print(f"{count} tables, {count * 3} inserts, errors: {dict(errors)}")
