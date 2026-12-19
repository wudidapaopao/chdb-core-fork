"""What a user does right after `pip install chdb-core chdb` on Windows. Exits non-zero on any failure."""
import os, sys, tempfile, time
t = time.time()
import chdb
print("import", round(time.time() - t, 1), "s; chdb", chdb.__version__, "on", sys.version.split()[0])
print(chdb.query("SELECT version(), lowerUTF8('ÄÖÜ'), stem('running', 'en'), timezone()", "CSV"), end="")
df = chdb.query("SELECT number AS n, toString(number) AS s FROM numbers(5)", "DataFrame")
assert list(df["n"]) == [0, 1, 2, 3, 4], df
import pandas as pd
src = pd.DataFrame({"a": [1, 2, 3], "b": ["x", "y", "z"]})
assert str(chdb.query("SELECT sum(a) FROM Python(src)", "CSV")).strip() == "6"
t0 = time.time(); chdb.query("SELECT sleep(1)"); assert time.time() - t0 >= 0.9, "sleep did not wait"
with tempfile.TemporaryDirectory(prefix="chdb 用户 ") as d:
    from chdb import session
    s = session.Session(os.path.join(d, "db"))
    s.query("CREATE TABLE t (x UInt64) ENGINE = MergeTree ORDER BY x")
    s.query("INSERT INTO t SELECT number FROM numbers(100)")
    assert str(s.query("SELECT count() FROM t", "CSV")).strip() == "100"
    s.close()
    path = os.path.join(d, "data.csv")
    src.to_csv(path, index=False)
    import datastore as ds
    frame = ds.read_csv(path)
    assert frame["a"].sum() == 6, frame
    print("DataStore", getattr(ds, "__version__", "?"), "ok")
print("PASS")
