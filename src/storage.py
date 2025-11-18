import sqlite3
from datetime import datetime

class HistoryDB:
    def __init__(self, path: str):
        self.path = path
        self._init()

    def _init(self):
        with sqlite3.connect(self.path) as con:
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS history(
                    ts TEXT, url TEXT, score INTEGER, label TEXT, data TEXT
                )
                """
            )

    def save(self, result):
        with sqlite3.connect(self.path) as con:
            con.execute(
                "INSERT INTO history(ts,url,score,label,data) VALUES(?,?,?,?,?)",
                (datetime.utcnow().isoformat(), result.url, result.score, result.label, result.model_dump_json()),
            )

    def last(self, limit: int = 100):
        with sqlite3.connect(self.path) as con:
            cur = con.execute("SELECT ts,url,score,label,data FROM history ORDER BY ts DESC LIMIT ?", (limit,))
            cols = [c[0] for c in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]
            
    def get_recent_analysis(self, url: str, max_age_minutes: int = 60):
        """Retorna a análise mais recente de uma URL se estiver dentro do limite de tempo"""
        with sqlite3.connect(self.path) as con:
            cur = con.execute(
                """
                SELECT ts, url, score, label, data
                FROM history 
                WHERE url = ? 
                AND datetime(ts) > datetime('now', '-' || ? || ' minutes')
                ORDER BY ts DESC 
                LIMIT 1
                """,
                (url, max_age_minutes)
            )
            row = cur.fetchone()
            if row:
                cols = [c[0] for c in cur.description]
                return dict(zip(cols, row))
