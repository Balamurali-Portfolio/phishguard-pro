"""
Database Layer — SQLite storage for analyses, feedback, and retraining history.
Supports the Active Learning feedback loop without requiring a separate PostgreSQL server.
"""

import os
import json
import hashlib
import datetime
import sqlite3
from typing import List, Dict, Optional, Any

# --- Configuration ---
DB_FILE = os.path.join(os.path.dirname(__file__), "phishguard.db")

# --- Schema ---
SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS email_analyses (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    email_id        VARCHAR(255) UNIQUE NOT NULL,
    subject         TEXT,
    body_hash       VARCHAR(64),
    sender          TEXT,
    verdict         VARCHAR(20) NOT NULL,
    confidence      FLOAT NOT NULL,
    phishing_prob   FLOAT NOT NULL,
    header_score    FLOAT DEFAULT 0,
    content_score   FLOAT DEFAULT 0,
    url_score       FLOAT DEFAULT 0,
    is_uncertain    INTEGER DEFAULT 0,
    raw_features    TEXT,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS user_feedback (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    email_id        VARCHAR(255) NOT NULL,
    user_label      VARCHAR(20) NOT NULL,
    model_verdict   VARCHAR(20),
    model_confidence FLOAT,
    was_uncertain   INTEGER DEFAULT 0,
    email_text      TEXT,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(email_id) REFERENCES email_analyses(email_id)
);

CREATE TABLE IF NOT EXISTS retrain_history (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    trigger_type    VARCHAR(20) NOT NULL,
    num_new_labels  INTEGER NOT NULL,
    total_samples   INTEGER NOT NULL,
    accuracy_before FLOAT,
    accuracy_after  FLOAT,
    f1_before       FLOAT,
    f1_after        FLOAT,
    model_version   VARCHAR(50),
    duration_secs   FLOAT,
    status          VARCHAR(20) DEFAULT 'completed',
    error_message   TEXT,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_analyses_uncertain ON email_analyses(is_uncertain);
CREATE INDEX IF NOT EXISTS idx_feedback_created ON user_feedback(created_at);
CREATE INDEX IF NOT EXISTS idx_analyses_email_id ON email_analyses(email_id);
"""

class Database:
    """SQLite database manager for PhishGuard Active Learning."""

    def __init__(self):
        self._conn = None

    def connect(self):
        """Connect to SQLite and create tables."""
        try:
            self._conn = sqlite3.connect(DB_FILE, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            print(f"[Database] Connected to SQLite DB at {DB_FILE}")
            self._create_tables()
        except Exception as e:
            print(f"[Database] WARNING — Could not connect to SQLite: {e}")
            self._conn = None

    def _create_tables(self):
        """Create tables if they don't exist."""
        if not self._conn:
            return
        try:
            cur = self._conn.cursor()
            cur.executescript(SCHEMA_SQL)
            self._conn.commit()
            print("[Database] Tables verified/created (SQLite).")
        except Exception as e:
            print(f"[Database] Table creation error: {e}")

    @property
    def is_connected(self) -> bool:
        return self._conn is not None

    def save_analysis(self, email_id: str, subject: str, body: str, sender: str,
                      verdict: str, confidence: float, phishing_prob: float,
                      header_score: float = 0, content_score: float = 0,
                      url_score: float = 0, is_uncertain: bool = False,
                      raw_features: Optional[Dict] = None) -> bool:
        """Save an email analysis result using INSERT OR REPLACE."""
        if not self.is_connected:
            return False
            
        body_hash = hashlib.sha256(body.encode('utf-8', errors='ignore')).hexdigest()[:16]
        try:
            cur = self._conn.cursor()
            cur.execute("""
                INSERT OR REPLACE INTO email_analyses
                    (email_id, subject, body_hash, sender, verdict, confidence,
                     phishing_prob, header_score, content_score, url_score,
                     is_uncertain, raw_features)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                email_id, subject[:500], body_hash, sender[:200],
                verdict, confidence, phishing_prob,
                header_score, content_score, url_score,
                1 if is_uncertain else 0,
                json.dumps(raw_features) if raw_features else None,
            ))
            self._conn.commit()
            return True
        except Exception as e:
            print(f"[Database] Save analysis error: {e}")
            return False

    def save_feedback(self, email_id: str, user_label: str, email_text: str = "") -> bool:
        """Save user feedback (phishing/legitimate label) for an email."""
        if not self.is_connected:
            return False
        try:
            cur = self._conn.cursor()
            cur.execute("SELECT verdict, confidence, is_uncertain FROM email_analyses WHERE email_id = ?", (email_id,))
            analysis = cur.fetchone()

            model_verdict = dict(analysis)['verdict'] if analysis else None
            model_confidence = dict(analysis)['confidence'] if analysis else None
            was_uncertain = dict(analysis)['is_uncertain'] if analysis else 0

            cur.execute("""
                INSERT INTO user_feedback
                    (email_id, user_label, model_verdict, model_confidence, was_uncertain, email_text)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                email_id, user_label, model_verdict, model_confidence,
                was_uncertain, email_text[:5000],
            ))
            self._conn.commit()
            return True
        except Exception as e:
            print(f"[Database] Save feedback error: {e}")
            return False

    def get_uncertain_emails(self, limit: int = 50) -> List[Dict]:
        """Get emails flagged as uncertain that haven't been labeled yet."""
        if not self.is_connected:
            return []
        try:
            cur = self._conn.cursor()
            cur.execute("""
                SELECT a.email_id, a.subject, a.sender, a.verdict,
                       a.confidence, a.phishing_prob, a.created_at
                FROM email_analyses a
                LEFT JOIN user_feedback f ON a.email_id = f.email_id
                WHERE a.is_uncertain = 1 AND f.id IS NULL
                ORDER BY ABS(a.phishing_prob - 0.5) ASC
                LIMIT ?
            """, (limit,))
            return [dict(row) for row in cur.fetchall()]
        except Exception as e:
            print(f"[Database] Get uncertain error: {e}")
            return []

    def get_feedback_stats(self) -> Dict:
        """Get statistics about user feedback for the dashboard."""
        if not self.is_connected:
            return {"available": False}
        try:
            cur = self._conn.cursor()
            cur.execute("SELECT COUNT(*) as total FROM user_feedback")
            total = cur.fetchone()['total']

            cur.execute("""
                SELECT COUNT(*) as since_retrain FROM user_feedback
                WHERE created_at > COALESCE(
                    (SELECT MAX(created_at) FROM retrain_history WHERE status = 'completed'),
                    '1970-01-01'
                )
            """)
            since_retrain = cur.fetchone()['since_retrain']

            cur.execute("SELECT user_label, COUNT(*) as count FROM user_feedback GROUP BY user_label")
            labels = {row['user_label']: row['count'] for row in cur.fetchall()}

            cur.execute("SELECT COUNT(*) as corrections FROM user_feedback WHERE user_label != model_verdict")
            corrections = cur.fetchone()['corrections']

            cur.execute("""
                SELECT COUNT(*) as pending FROM email_analyses a
                LEFT JOIN user_feedback f ON a.email_id = f.email_id
                WHERE a.is_uncertain = 1 AND f.id IS NULL
            """)
            pending = cur.fetchone()['pending']

            cur.execute("SELECT COUNT(*) as total_scanned FROM email_analyses")
            total_scanned = cur.fetchone()['total_scanned']

            return {
                "available": True,
                "total_feedback": total,
                "since_last_retrain": since_retrain,
                "labels_needed_for_retrain": max(0, 50 - since_retrain),
                "label_breakdown": labels,
                "model_corrections": corrections,
                "pending_review": pending,
                "total_scanned": total_scanned,
            }
        except Exception as e:
            print(f"[Database] Stats error: {e}")
            return {"available": False, "error": str(e)}

    def get_all_feedback_for_training(self) -> List[Dict]:
        """Export all user feedback with email text for retraining."""
        if not self.is_connected:
            return []
        try:
            cur = self._conn.cursor()
            cur.execute("""
                SELECT f.email_text as text,
                       CASE WHEN f.user_label = 'phishing' THEN 1 ELSE 0 END as label,
                       f.created_at
                FROM user_feedback f
                WHERE f.email_text IS NOT NULL AND f.email_text != ''
                ORDER BY f.created_at
            """)
            return [dict(row) for row in cur.fetchall()]
        except Exception as e:
            print(f"[Database] Export feedback error: {e}")
            return []

    def save_retrain_record(self, trigger_type: str, num_new_labels: int, total_samples: int,
                            accuracy_before: float = None, accuracy_after: float = None,
                            f1_before: float = None, f1_after: float = None, model_version: str = None,
                            duration_secs: float = None, status: str = "completed", error_message: str = None) -> bool:
        if not self.is_connected:
            return False
        try:
            cur = self._conn.cursor()
            cur.execute("""
                INSERT INTO retrain_history
                    (trigger_type, num_new_labels, total_samples,
                     accuracy_before, accuracy_after, f1_before, f1_after,
                     model_version, duration_secs, status, error_message)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                trigger_type, num_new_labels, total_samples,
                accuracy_before, accuracy_after, f1_before, f1_after,
                model_version, duration_secs, status, error_message,
            ))
            self._conn.commit()
            return True
        except Exception as e:
            print(f"[Database] Save retrain record error: {e}")
            return False

    def get_retrain_history(self, limit: int = 10) -> List[Dict]:
        if not self.is_connected:
            return []
        try:
            cur = self._conn.cursor()
            cur.execute("SELECT * FROM retrain_history ORDER BY created_at DESC LIMIT ?", (limit,))
            return [dict(row) for row in cur.fetchall()]
        except Exception as e:
            print(f"[Database] Get retrain history error: {e}")
            return []

    def check_retrain_needed(self) -> bool:
        if not self.is_connected:
            return False
        try:
            cur = self._conn.cursor()
            cur.execute("""
                SELECT COUNT(*) as new_labels FROM user_feedback
                WHERE created_at > COALESCE(
                    (SELECT MAX(created_at) FROM retrain_history WHERE status = 'completed'),
                    '1970-01-01'
                )
            """)
            return cur.fetchone()['new_labels'] >= 50
        except Exception as e:
            print(f"[Database] Retrain check error: {e}")
            return False

    def close(self):
        if self._conn:
            self._conn.close()
            print("[Database] SQLite Connection closed.")

db = Database()
