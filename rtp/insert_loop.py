"""Lab: INSERT in a loop with the released wheel. usage: insert_loop.py <directory> <seconds>"""
import collections, sys, time
from chdb import session

s = session.Session(sys.argv[1])
s.query("CREATE TABLE IF NOT EXISTS t (a UInt64, b String) ENGINE = MergeTree ORDER BY a")
errors, n, end = collections.Counter(), 0, time.time() + float(sys.argv[2])
while time.time() < end:
    n += 1
    try:
        s.query("INSERT INTO t SELECT number, toString(number) FROM numbers(1000)")
    except Exception as e:
        errors[str(e).replace("\n", " ")[:220]] += 1
print(f"  {n} INSERT, {sum(errors.values())} failed", flush=True)
for text, count in errors.most_common(3):
    print(f"    {count} x {text}", flush=True)
