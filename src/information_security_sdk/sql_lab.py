"""Deterministic SQL injection demonstration using only an in-memory database."""

import sqlite3
from contextlib import closing


def run_sql_lab():
    """Compare unsafe interpolation and parameter binding on synthetic records."""
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE accounts (name TEXT NOT NULL)")
        db.executemany("INSERT INTO accounts VALUES (?)", [("alice",), ("bob",)])
        # Fixed input, never supplied to an external application or network service.
        test_input = "missing' OR '1'='1"
        unsafe = db.execute(
            f"SELECT name FROM accounts WHERE name = '{test_input}'"
        ).fetchall()
        bound = db.execute(
            "SELECT name FROM accounts WHERE name = ?", (test_input,)
        ).fetchall()
        normal = db.execute(
            "SELECT name FROM accounts WHERE name = ?", ("alice",)
        ).fetchall()
    return {
        "scope": "in-memory SQLite; synthetic records; no network",
        "unsafe_interpolation_rows": len(unsafe),
        "parameterized_rows": len(bound),
        "normal_parameterized_rows": len(normal),
        "demonstrated": len(unsafe) == 2 and len(bound) == 0 and len(normal) == 1,
        "limitation": "This demonstration does not assess any external application.",
    }
