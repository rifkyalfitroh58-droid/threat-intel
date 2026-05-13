"""
THREAT INTEL — database.py
Semua operasi database SQLite
"""
import sqlite3
import os
import sys
import pandas as pd
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import DB_PATH

def get_conn():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    return sqlite3.connect(DB_PATH)

def ensure_db():
    """Buat semua tabel jika belum ada."""
    conn = get_conn()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS monitors (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            keyword     TEXT NOT NULL,
            created_at  TEXT NOT NULL,
            is_active   INTEGER DEFAULT 1,
            total_hits  INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS articles (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id      INTEGER,
            title           TEXT,
            description     TEXT,
            content         TEXT,
            source          TEXT,
            url             TEXT,
            published_at    TEXT,
            platform        TEXT DEFAULT 'news',
            sentiment       REAL DEFAULT 0.0,
            hoax_score      REAL DEFAULT 0.0,
            hate_score      REAL DEFAULT 0.0,
            provok_score    REAL DEFAULT 0.0,
            threat_score    REAL DEFAULT 0.0,
            threat_dominant TEXT DEFAULT 'NORMAL',
            FOREIGN KEY(monitor_id) REFERENCES monitors(id)
        );

        CREATE TABLE IF NOT EXISTS narratives (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id  INTEGER,
            label       TEXT,
            keywords    TEXT,
            count       INTEGER DEFAULT 0,
            created_at  TEXT,
            FOREIGN KEY(monitor_id) REFERENCES monitors(id)
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id      INTEGER,
            article_id      INTEGER,
            alert_type      TEXT,
            threat_score    REAL,
            message         TEXT,
            created_at      TEXT,
            is_read         INTEGER DEFAULT 0,
            FOREIGN KEY(monitor_id) REFERENCES monitors(id)
        );

        CREATE TABLE IF NOT EXISTS spread_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id  INTEGER,
            logged_at   TEXT,
            count       INTEGER DEFAULT 0,
            velocity    REAL DEFAULT 0.0,
            FOREIGN KEY(monitor_id) REFERENCES monitors(id)
        );
    """)
    conn.commit()
    conn.close()


# ── Monitor CRUD ──────────────────────────────────────────────────────────────
def add_monitor(keyword: str) -> int:
    conn = get_conn()
    now  = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    cur  = conn.execute(
        "INSERT INTO monitors (keyword, created_at) VALUES (?,?)",
        (keyword.strip(), now)
    )
    mid = cur.lastrowid
    conn.commit()
    conn.close()
    return mid

def get_monitors() -> pd.DataFrame:
    try:
        conn = get_conn()
        df   = pd.read_sql(
            "SELECT * FROM monitors WHERE is_active=1 ORDER BY created_at DESC", conn
        )
        conn.close()
        return df
    except Exception:
        return pd.DataFrame()

def delete_monitor(monitor_id: int):
    conn = get_conn()
    for tbl in ["spread_log","alerts","narratives","articles"]:
        conn.execute(f"DELETE FROM {tbl} WHERE monitor_id=?", (monitor_id,))
    conn.execute("DELETE FROM monitors WHERE id=?", (monitor_id,))
    conn.commit()
    conn.close()

def update_monitor_hits(monitor_id: int, total: int):
    conn = get_conn()
    conn.execute("UPDATE monitors SET total_hits=? WHERE id=?", (total, monitor_id))
    conn.commit()
    conn.close()


# ── Article operations ────────────────────────────────────────────────────────
def save_articles(monitor_id: int, articles: list) -> int:
    """Simpan artikel ke DB, return jumlah yang berhasil disimpan."""
    conn = get_conn()
    cur  = conn.cursor()
    n    = 0
    for art in articles:
        try:
            cur.execute("""
                INSERT INTO articles
                (monitor_id,title,description,content,source,url,published_at,
                 platform,sentiment,hoax_score,hate_score,provok_score,
                 threat_score,threat_dominant)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """, (
                monitor_id,
                art.get("title",""),
                art.get("description",""),
                art.get("content",""),
                art.get("source",""),
                art.get("url",""),
                art.get("published_at",""),
                art.get("platform","news"),
                art.get("sentiment",0.0),
                art.get("hoax_score",0.0),
                art.get("hate_score",0.0),
                art.get("provok_score",0.0),
                art.get("threat_score",0.0),
                art.get("threat_dominant","NORMAL"),
            ))
            n += 1
        except Exception:
            continue
    conn.commit()
    conn.close()
    return n

def load_articles(monitor_id: int) -> pd.DataFrame:
    try:
        conn = get_conn()
        df   = pd.read_sql(
            "SELECT * FROM articles WHERE monitor_id=? ORDER BY published_at DESC",
            conn, params=(monitor_id,)
        )
        conn.close()
        df["published_at"] = pd.to_datetime(df["published_at"], errors="coerce")
        return df
    except Exception:
        return pd.DataFrame()

def load_all_articles() -> pd.DataFrame:
    try:
        conn = get_conn()
        df   = pd.read_sql(
            """SELECT a.*, m.keyword as monitor_keyword
               FROM articles a
               JOIN monitors m ON a.monitor_id = m.id
               ORDER BY a.published_at DESC""",
            conn
        )
        conn.close()
        df["published_at"] = pd.to_datetime(df["published_at"], errors="coerce")
        return df
    except Exception:
        return pd.DataFrame()


# ── Alert operations ──────────────────────────────────────────────────────────
def save_alert(monitor_id: int, article_id: int,
               alert_type: str, threat_score: float, message: str):
    conn = get_conn()
    now  = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("""
        INSERT INTO alerts (monitor_id,article_id,alert_type,threat_score,message,created_at)
        VALUES (?,?,?,?,?,?)
    """, (monitor_id, article_id, alert_type, threat_score, message, now))
    conn.commit()
    conn.close()

def load_alerts(limit: int = 50) -> pd.DataFrame:
    try:
        conn = get_conn()
        df   = pd.read_sql(f"""
            SELECT a.*, m.keyword as monitor_keyword
            FROM alerts a
            JOIN monitors m ON a.monitor_id = m.id
            ORDER BY a.created_at DESC LIMIT {limit}
        """, conn)
        conn.close()
        df["created_at"] = pd.to_datetime(df["created_at"], errors="coerce")
        return df
    except Exception:
        return pd.DataFrame()

def count_unread_alerts() -> int:
    try:
        conn = get_conn()
        n    = conn.execute("SELECT COUNT(*) FROM alerts WHERE is_read=0").fetchone()[0]
        conn.close()
        return n
    except Exception:
        return 0

def mark_alerts_read():
    conn = get_conn()
    conn.execute("UPDATE alerts SET is_read=1")
    conn.commit()
    conn.close()


# ── Narrative operations ──────────────────────────────────────────────────────
def save_narratives(monitor_id: int, clusters: list):
    conn = get_conn()
    conn.execute("DELETE FROM narratives WHERE monitor_id=?", (monitor_id,))
    now  = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    import json
    for c in clusters:
        conn.execute("""
            INSERT INTO narratives (monitor_id,label,keywords,count,created_at)
            VALUES (?,?,?,?,?)
        """, (monitor_id, c["label"], json.dumps(c["keywords"]), c["count"], now))
    conn.commit()
    conn.close()

def load_narratives(monitor_id: int) -> pd.DataFrame:
    try:
        conn = get_conn()
        df   = pd.read_sql(
            "SELECT * FROM narratives WHERE monitor_id=? ORDER BY count DESC",
            conn, params=(monitor_id,)
        )
        conn.close()
        return df
    except Exception:
        return pd.DataFrame()


# ── Spread log ────────────────────────────────────────────────────────────────
def log_spread(monitor_id: int, count: int, velocity: float):
    conn = get_conn()
    now  = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO spread_log (monitor_id,logged_at,count,velocity) VALUES (?,?,?,?)",
        (monitor_id, now, count, velocity)
    )
    conn.commit()
    conn.close()

def load_spread_log(monitor_id: int) -> pd.DataFrame:
    try:
        conn = get_conn()
        df   = pd.read_sql(
            "SELECT * FROM spread_log WHERE monitor_id=? ORDER BY logged_at DESC LIMIT 100",
            conn, params=(monitor_id,)
        )
        conn.close()
        df["logged_at"] = pd.to_datetime(df["logged_at"], errors="coerce")
        return df
    except Exception:
        return pd.DataFrame()


# ── Stats aggregation ─────────────────────────────────────────────────────────
def get_global_stats() -> dict:
    try:
        conn  = get_conn()
        total = conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0]
        high  = conn.execute(
            "SELECT COUNT(*) FROM articles WHERE threat_score >= 60"
        ).fetchone()[0]
        hoax  = conn.execute(
            "SELECT COUNT(*) FROM articles WHERE hoax_score >= 50"
        ).fetchone()[0]
        hate  = conn.execute(
            "SELECT COUNT(*) FROM articles WHERE hate_score >= 40"
        ).fetchone()[0]
        avg_t = conn.execute(
            "SELECT AVG(threat_score) FROM articles"
        ).fetchone()[0] or 0.0
        conn.close()
        return {
            "total":        total,
            "high_threat":  high,
            "hoax_count":   hoax,
            "hate_count":   hate,
            "avg_threat":   round(avg_t, 1),
        }
    except Exception:
        return {"total":0,"high_threat":0,"hoax_count":0,"hate_count":0,"avg_threat":0.0}
