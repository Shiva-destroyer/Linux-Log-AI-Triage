import sqlite3
import os
from loguru import logger
from datetime import datetime

DB_PATH = "data/alerts.db"

def get_connection():
    """Creates a connection with highly optimized SQLite PRAGMAs for enterprise usage."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    
    # Enterprise Optimizations:
    # WAL mode allows concurrent reading and writing without locking the DB.
    conn.execute("PRAGMA journal_mode=WAL;") 
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.row_factory = sqlite3.Row # Returns rows as dictionaries, not just tuples
    return conn

def init_db():
    """Initializes the database schema with performance indexes."""
    try:
        with get_connection() as conn:
            conn.execute('''
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    rule_id TEXT,
                    rule_name TEXT,
                    severity TEXT,
                    mitre_tactic TEXT,
                    mitre_technique TEXT,
                    raw_log TEXT,
                    ai_assessment TEXT
                )
            ''')
            # Indexes drastically speed up searching and report generation
            conn.execute('CREATE INDEX IF NOT EXISTS idx_severity ON alerts(severity);')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_timestamp ON alerts(timestamp);')
        logger.success(f"[DB] Initialized robust SQLite schema at {DB_PATH}")
    except Exception as e:
        logger.error(f"[DB] Initialization failed: {e}")

def insert_alert(rule_id, rule_name, severity, mitre_tactic, mitre_technique, raw_log, ai_assessment):
    """Inserts a normalized alert using parameterized queries to prevent SQL Injection."""
    try:
        with get_connection() as conn:
            conn.execute('''
                INSERT INTO alerts 
                (rule_id, rule_name, severity, mitre_tactic, mitre_technique, raw_log, ai_assessment) 
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (rule_id, rule_name, severity, mitre_tactic, mitre_technique, raw_log, ai_assessment))
    except Exception as e:
        logger.error(f"[DB] Failed to insert alert: {e}")

def get_daily_metrics(target_date: str):
    """Fetches aggregated metrics for the daily reporting engine."""
    try:
        with get_connection() as conn:
            total = conn.execute("SELECT COUNT(*) FROM alerts WHERE date(timestamp) = ?", (target_date,)).fetchone()[0]
            critical = conn.execute("SELECT COUNT(*) FROM alerts WHERE date(timestamp) = ? AND severity = 'CRITICAL'", (target_date,)).fetchone()[0]
            
            # Fetch the top triggered rules for the day
            top_rules = conn.execute('''
                SELECT rule_name, COUNT(*) as count 
                FROM alerts 
                WHERE date(timestamp) = ? 
                GROUP BY rule_name 
                ORDER BY count DESC LIMIT 5
            ''', (target_date,)).fetchall()
            
            # Fetch recent critical alerts
            critical_alerts = conn.execute('''
                SELECT timestamp, rule_name, mitre_technique, ai_assessment 
                FROM alerts 
                WHERE date(timestamp) = ? AND severity = 'CRITICAL'
                ORDER BY timestamp DESC LIMIT 5
            ''', (target_date,)).fetchall()

            return {
                "date": target_date,
                "total_alerts": total,
                "critical_alerts_count": critical,
                "top_rules": [dict(r) for r in top_rules],
                "recent_criticals": [dict(r) for r in critical_alerts]
            }
    except Exception as e:
        logger.error(f"[DB] Failed to fetch metrics: {e}")
        return None