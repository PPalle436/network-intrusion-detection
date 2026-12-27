"""SQLite event and alert storage."""
import sqlite3, time
def init(db="ids.db"):
    c=sqlite3.connect(db); c.execute("CREATE TABLE IF NOT EXISTS alerts(ts REAL, severity TEXT, message TEXT)"); return c
def save(c, alerts):
    c.executemany("INSERT INTO alerts VALUES (?,?,?)", [(time.time(),s,m) for s,m in alerts]); c.commit()
def recent(c, n=50): return c.execute("SELECT ts,severity,message FROM alerts ORDER BY ts DESC LIMIT ?", (n,)).fetchall()
