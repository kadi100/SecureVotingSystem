"""
db.py
Creates the three tables exactly as agreed in contracts.py.
Safe to run many times (CREATE TABLE IF NOT EXISTS).

Run from the project folder:
    python db.py
"""

import sqlite3

from contracts import DB_FILE

SCHEMA = """
CREATE TABLE IF NOT EXISTS students (
    student_id     TEXT PRIMARY KEY,
    password_hash  TEXT NOT NULL,
    is_eligible    INTEGER NOT NULL DEFAULT 1,
    token_hash     TEXT UNIQUE,
    is_used        INTEGER NOT NULL DEFAULT 0
);

-- No student id, token or token hash here: identity is kept out of the votes.
-- vote_id is RANDOM (not 1, 2, 3...) and the table is WITHOUT ROWID, so the
-- database does not keep the order in which votes were cast. Otherwise someone
-- who knows the order students voted in could link each student to a vote.
CREATE TABLE IF NOT EXISTS votes (
    vote_id        TEXT PRIMARY KEY DEFAULT (lower(hex(randomblob(16)))),
    ciphertext_b64 TEXT NOT NULL,
    nonce_b64      TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS admins (
    username       TEXT PRIMARY KEY,
    password_hash  TEXT NOT NULL
);
"""


def init_db(db_file: str = DB_FILE) -> None:
    conn = sqlite3.connect(db_file)
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()


if __name__ == "__main__":
    init_db()
    print(f"Database ready: {DB_FILE}")
