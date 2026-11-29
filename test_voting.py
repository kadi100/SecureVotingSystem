"""
test_voting.py - tests for the voting interface part.
Self-contained: builds its own temporary database with the schema from
contracts.py, so it does not depend on db.py.
Run from the project folder:  python test_voting.py
"""
import os
import sqlite3
import sys
import tempfile
import threading

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJECT_DIR)

import token_validation
import voting
from crypto import decrypt_vote, get_encryption_key

FUTURE = "2099-01-01T00:00:00+03:00"
PAST = "2020-01-01T00:00:00+03:00"

tmp = tempfile.mkdtemp()
os.chdir(tmp)                                   # key file is created here, not in the repo
os.environ.pop("VOTING_AES_KEY", None)
token_validation.DB_FILE = os.path.join(tmp, "test.db")

conn = sqlite3.connect(token_validation.DB_FILE)
conn.executescript("""
CREATE TABLE students (student_id TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
    is_eligible INTEGER NOT NULL DEFAULT 1, token_hash TEXT UNIQUE,
    is_used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE votes (vote_id INTEGER PRIMARY KEY AUTOINCREMENT,
    ciphertext_b64 TEXT NOT NULL, nonce_b64 TEXT NOT NULL);
""")
tokens = {}
for sid, eligible in [("s1", 1), ("s2", 1), ("s3", 1), ("s4", 1), ("s5", 1), ("s6", 0)]:
    raw = f"token-{sid}"
    tokens[sid] = raw
    conn.execute("INSERT INTO students VALUES (?,?,?,?,0)",
                 (sid, "x", eligible, token_validation.hash_token(raw)))
conn.commit(); conn.close()


def count_votes() -> int:
    c = sqlite3.connect(token_validation.DB_FILE)
    n = c.execute("SELECT COUNT(*) FROM votes").fetchone()[0]
    c.close()
    return n


# 1 list_candidates
cands = voting.list_candidates()
assert len(cands) >= 2 and all({"id", "name"} <= set(c) for c in cands)
print("1 list_candidates OK")

# 2 successful vote, and it is stored encrypted
ok, msg = voting.submit_vote(tokens["s1"], "c1", FUTURE)
assert ok, msg
c = sqlite3.connect(token_validation.DB_FILE)
ct, nonce = c.execute("SELECT ciphertext_b64, nonce_b64 FROM votes").fetchone()
c.close()
assert "c1" not in ct and decrypt_vote(ct, nonce, get_encryption_key()) == "c1"
print("2 valid vote stored encrypted OK")

# 3 invalid token
before = count_votes()
ok, _ = voting.submit_vote("not-a-real-token", "c1", FUTURE)
assert not ok and count_votes() == before
print("3 invalid token rejected OK")

# 4 token reuse
ok, _ = voting.submit_vote(tokens["s1"], "c2", FUTURE)
assert not ok and count_votes() == before
print("4 token reuse rejected OK")

# 5 late vote (token must stay unused)
ok, msg = voting.submit_vote(tokens["s2"], "c1", PAST)
assert not ok and "deadline" in msg.lower() and count_votes() == before
ok, _ = voting.submit_vote(tokens["s2"], "c1", FUTURE)
assert ok
print("5 late vote rejected, token not burned OK")

# 6 invalid candidate / empty token (token must stay unused)
ok, _ = voting.submit_vote(tokens["s3"], "zzz", FUTURE); assert not ok
ok, _ = voting.submit_vote("   ", "c1", FUTURE); assert not ok
ok, _ = voting.submit_vote(tokens["s3"], "c3", FUTURE); assert ok
print("6 invalid candidate / empty token rejected OK")

# 7 ineligible student
ok, _ = voting.submit_vote(tokens["s6"], "c1", FUTURE); assert not ok
print("7 ineligible student rejected OK")

# 8 simultaneous submissions with the same token -> exactly one success
before = count_votes()
results = []
def worker():
    results.append(voting.submit_vote(tokens["s4"], "c2", FUTURE)[0])
threads = [threading.Thread(target=worker) for _ in range(15)]
[t.start() for t in threads]; [t.join() for t in threads]
assert results.count(True) == 1 and count_votes() == before + 1
print("8 15 simultaneous submissions -> exactly 1 accepted OK")

print("ALL TESTS PASSED")