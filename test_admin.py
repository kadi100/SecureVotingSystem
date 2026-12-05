import base64
import os
import sqlite3
import sys
import tempfile

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJECT_DIR)

import admin
from crypto import encrypt_vote, get_encryption_key

FUTURE = "2099-01-01T00:00:00+03:00"
PAST = "2020-01-01T00:00:00+03:00"

tmp = tempfile.mkdtemp()
os.chdir(tmp)
os.environ.pop("VOTING_AES_KEY", None)
admin.DB_FILE = os.path.join(tmp, "test.db")

conn = sqlite3.connect(admin.DB_FILE)
conn.execute("CREATE TABLE votes (vote_id INTEGER PRIMARY KEY AUTOINCREMENT, "
             "ciphertext_b64 TEXT NOT NULL, nonce_b64 TEXT NOT NULL)")
conn.commit(); conn.close()

key = get_encryption_key()


def add_votes(choices):
    c = sqlite3.connect(admin.DB_FILE)
    for ch in choices:
        ct, nonce = encrypt_vote(ch, key)
        c.execute("INSERT INTO votes (ciphertext_b64, nonce_b64) VALUES (?,?)", (ct, nonce))
    c.commit(); c.close()


def clear_votes():
    c = sqlite3.connect(admin.DB_FILE)
    c.execute("DELETE FROM votes"); c.commit(); c.close()


assert admin.create_admin("admin", "S3cret!")[0]
assert not admin.create_admin("admin", "other")[0]
assert admin.authenticate_admin("admin", "S3cret!")[0]
assert not admin.authenticate_admin("admin", "wrong")[0]
assert not admin.authenticate_admin("nobody", "S3cret!")[0]
assert not admin.authenticate_admin("", "")[0]
c = sqlite3.connect(admin.DB_FILE)
stored = c.execute("SELECT password_hash FROM admins").fetchone()[0]; c.close()
assert "S3cret!" not in stored
print("1 admin login: correct accepted, wrong/unknown/empty rejected OK")

add_votes(["c1"])
try:
    admin.tally_votes(FUTURE); raise SystemExit("FAIL")
except PermissionError:
    pass
print("2 tally before deadline refused OK")

clear_votes(); add_votes(["c1", "c1", "c2", "c1", "c2"])
counts = admin.tally_votes(PAST)
assert counts == {"c1": 3, "c2": 2, "c3": 0}, counts
assert admin.determine_winner(counts) == "c1"
print("3 accurate count and single winner OK")

clear_votes(); add_votes(["c1", "c2", "c1", "c2", "c3"])
counts = admin.tally_votes(PAST)
assert admin.determine_winner(counts) == "TIE:c1,c2"
print("4 tie reported OK")

clear_votes()
counts = admin.tally_votes(PAST)
assert counts == {"c1": 0, "c2": 0, "c3": 0}
assert admin.determine_winner(counts) == "NO_VOTES"
assert admin.determine_winner({}) == "NO_VOTES"
print("5 zero votes handled OK")

clear_votes(); add_votes(["c1", "c1", "c2"])
c = sqlite3.connect(admin.DB_FILE)
first_id = c.execute("SELECT MIN(vote_id) FROM votes").fetchone()[0]
ct, nonce = c.execute("SELECT ciphertext_b64, nonce_b64 FROM votes WHERE vote_id=?", (first_id,)).fetchone()
bad = bytearray(base64.b64decode(ct)); bad[0] ^= 1
c.execute("UPDATE votes SET ciphertext_b64=? WHERE vote_id=?",
          (base64.b64encode(bytes(bad)).decode(), first_id))
c.execute("INSERT INTO votes (ciphertext_b64, nonce_b64) VALUES ('###', '###')")
c.commit(); c.close()
add_votes(["zzz"])
counts, invalid = admin.tally_votes_detailed(PAST)
assert counts == {"c1": 1, "c2": 1, "c3": 0} and invalid == 3, (counts, invalid)
print("6 tampered / garbage / unknown-candidate votes ignored OK")

clear_votes()
ct, nonce = encrypt_vote("c1", os.urandom(32))
c = sqlite3.connect(admin.DB_FILE)
c.execute("INSERT INTO votes (ciphertext_b64, nonce_b64) VALUES (?,?)", (ct, nonce))
c.commit(); c.close()
counts, invalid = admin.tally_votes_detailed(PAST)
assert sum(counts.values()) == 0 and invalid == 1
print("7 wrong-key vote ignored OK")

c = sqlite3.connect(admin.DB_FILE)
c.execute("CREATE TABLE students (student_id TEXT PRIMARY KEY, password_hash TEXT, "
          "is_eligible INTEGER, token_hash TEXT, is_used INTEGER DEFAULT 0)")
c.commit(); c.close()
clear_votes(); add_votes(["c1", "c2", "c1"])
c = sqlite3.connect(admin.DB_FILE)
for i in range(3):
    c.execute("INSERT INTO students VALUES (?, 'x', 1, ?, 1)", (f"s{i}", f"h{i}"))
c.commit()
assert admin.check_vote_integrity()[0]
c.execute("INSERT INTO votes (ciphertext_b64, nonce_b64) "
          "SELECT ciphertext_b64, nonce_b64 FROM votes ORDER BY vote_id LIMIT 1")
c.commit()
counts, invalid = admin.tally_votes_detailed(PAST)
assert counts == {"c1": 2, "c2": 1, "c3": 0} and invalid == 1, (counts, invalid)
assert not admin.check_vote_integrity()[0]
c.execute("DELETE FROM votes WHERE vote_id = (SELECT MAX(vote_id) FROM votes)")
c.execute("DELETE FROM votes WHERE vote_id = (SELECT MIN(vote_id) FROM votes)")
c.commit(); c.close()
assert not admin.check_vote_integrity()[0]
print("8 copied vote not counted twice, deleted vote raises alert OK")

os.remove("voting_aes.key")
try:
    admin.tally_votes(PAST); raise SystemExit("FAIL")
except FileNotFoundError:
    assert not os.path.exists("voting_aes.key")
print("9 missing key -> error, no new key created OK")

print("ALL TESTS PASSED")