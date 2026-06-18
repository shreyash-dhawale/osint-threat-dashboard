import sqlite3, json, os
from datetime import datetime

DB_PATH = "data/scans.db"

def init_db():
    os.makedirs("data", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            target       TEXT NOT NULL,
            target_type  TEXT NOT NULL,
            score        INTEGER,
            verdict      TEXT,
            vt_malicious INTEGER,
            otx_pulses   INTEGER,
            open_ports   TEXT,
            raw_results  TEXT,
            scanned_at   TEXT NOT NULL
        )""")
    conn.commit()
    conn.close()

def save_scan(target, target_type, score_data, results):
    init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""INSERT INTO scans
        (target,target_type,score,verdict,vt_malicious,
         otx_pulses,open_ports,raw_results,scanned_at)
        VALUES (?,?,?,?,?,?,?,?,?)""", (
        target, target_type,
        score_data.get("score"),
        score_data.get("verdict"),
        results.get("virustotal",{}).get("malicious"),
        results.get("otx",{}).get("pulse_count"),
        json.dumps((results.get("shodan") or {}).get("open_ports",[])),
        json.dumps(results),
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    ))
    conn.commit()
    conn.close()

def get_history(target=None, limit=50):
    init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    if target:
        rows = conn.execute(
            "SELECT * FROM scans WHERE target=? ORDER BY scanned_at DESC LIMIT ?",
            (target, limit)).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY scanned_at DESC LIMIT ?",
            (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def compare_scans(target):
    init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM scans WHERE target=? ORDER BY scanned_at ASC",
        (target,)).fetchall()
    conn.close()
    if len(rows) < 2: return None
    first  = dict(rows[0])
    latest = dict(rows[-1])
    delta  = latest["score"] - first["score"]
    return {
        "target":        target,
        "first_seen":    first["scanned_at"],
        "first_score":   first["score"],
        "first_verdict": first["verdict"],
        "latest_score":  latest["score"],
        "latest_verdict":latest["verdict"],
        "score_delta":   delta,
        "trend": "⬆ Escalating" if delta > 0
                 else "⬇ Improving" if delta < 0
                 else "➡ Stable",
        "total_scans":   len(rows),
    }