# RouteSentry
# Author: Ahmed A. Ahmed (Mr.Deffult)
# GitHub: https://github.com/Deffult

"""Tiny SQLite store for recent simulation runs."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing

KEEP = 200


class Store:
    def __init__(self, location: str | None = None):
        location = location or os.environ.get("ROUTESENTRY_DB", "routesentry.db")
        self.path = location.removeprefix("sqlite:///")  # also accept the URL form
        with closing(self._connect()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS simulation_runs "
                       "(id INTEGER PRIMARY KEY AUTOINCREMENT, anomaly TEXT, result TEXT)")

    def _connect(self):
        return sqlite3.connect(self.path, timeout=10)

    def save(self, result: dict) -> int:
        with closing(self._connect()) as db, db:
            run_id = db.execute("INSERT INTO simulation_runs (anomaly, result) VALUES (?, ?)",
                                (result["anomaly"], json.dumps(result))).lastrowid
            db.execute("DELETE FROM simulation_runs WHERE id <= ?", (run_id - KEEP,))
        return run_id

    def get(self, run_id: int) -> dict | None:
        if not 0 < run_id < 2**63:
            return None
        with closing(self._connect()) as db:
            row = db.execute("SELECT result FROM simulation_runs WHERE id = ?",
                             (run_id,)).fetchone()
        return dict(json.loads(row[0]), id=run_id) if row else None
