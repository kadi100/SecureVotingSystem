"""
test_full_flow.py - end-to-end test of the whole system (all 5 members together):
    login -> token -> vote (encrypted) -> reuse / invalid / late rejected -> admin count
Self-contained: temporary database and key file.
Run from the project folder:  python test_full_flow.py
"""
import os
import sqlite3
import sys
import tempfile

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJECT_DIR)

import admin
import auth
import token_validation
import voting

FUTURE = "2099-01-01T00:00:00+03:00"
PAST = "2020-01-01T00:00:00+03:00"

tmp = tempfile.mkdtemp()
os.chdir(tmp)
os.environ.pop("VOTING_AES_KEY", None)
db = os.path.join(tmp, "test.db")
auth.DB_FILE = token_validation.DB_FILE = admin.DB_FILE = db

auth.seed_demo_students()
admin.create_admin("admin", "Admin@123")

# every eligible student logs in, gets a token and votes
choices = {"441100001": "c1", "441100002": "c2", "441100003": "c1",
           "441100004": "c3", "441100005": "c1"}
tokens = {}
for sid, cand in choices.items():
    assert auth.authenticate_student(sid, f"Pass@1{sid[-3:]}")[0]
    ok, tokens[sid] = auth.generate_voting_token(sid)
    assert ok
    ok, msg = voting.submit_vote(tokens[sid], cand, FUTURE)
    assert ok, msg
print("1 five students: login -> token -> vote OK")

# votes table holds no identity at all
c = sqlite3.connect(db)
cols = [r[1] for r in c.execute("PRAGMA table_info(votes)")]
rows = c.execute("SELECT ciphertext_b64, nonce_b64 FROM votes").fetchall()
c.close()
assert cols == ["vote_id", "ciphertext_b64", "nonce_b64"]
identity = list(choices) + list(tokens.values()) + [token_validation.hash_token(t) for t in tokens.values()]
for ct, nonce in rows:
    assert not any(s in ct or s in nonce for s in identity)
# the stored ciphertext must not be the readable candidate id
assert all(ct not in ("c1", "c2", "c3") for ct, _ in rows)
print("2 votes stored encrypted, no student id / token in votes table OK")

# voting order is not stored: random vote ids, and no hidden sequential rowid
c = sqlite3.connect(db)
ids = [r[0] for r in c.execute("SELECT vote_id FROM votes")]
try:
    c.execute("SELECT rowid FROM votes"); raise SystemExit("FAIL: votes table has a rowid")
except sqlite3.OperationalError:
    pass
c.close()
assert len(set(ids)) == len(ids) == 5
assert all(isinstance(i, str) and len(i) == 32 for i in ids)
print("2b random vote ids, no hidden insertion order OK")

# reuse, invalid token, late vote
assert not voting.submit_vote(tokens["441100001"], "c2", FUTURE)[0]
assert not voting.submit_vote("fake-token", "c2", FUTURE)[0]
assert auth.authenticate_student("441100001", "Pass@1001") == (False, auth.MSG_ALREADY_VOTED)
print("3 token reuse, invalid token, and re-login after voting rejected OK")

# admin cannot count while open; counts correctly after closing
try:
    admin.tally_votes(FUTURE); raise SystemExit("FAIL")
except PermissionError:
    pass
counts = admin.tally_votes(PAST)
assert counts == {"c1": 3, "c2": 1, "c3": 1}, counts
assert admin.determine_winner(counts) == "c1"
print("4 admin count after deadline: c1=3, c2=1, c3=1, winner c1 OK")

# a clean election passes the integrity check
assert admin.check_vote_integrity()[0]

# 5 a copied (replayed) encrypted vote row is NOT counted twice, and is reported
c = sqlite3.connect(db)
c.execute("INSERT INTO votes (vote_id, ciphertext_b64, nonce_b64) "
          "SELECT 'copied-row', ciphertext_b64, nonce_b64 FROM votes LIMIT 1")
c.commit(); c.close()
counts, invalid = admin.tally_votes_detailed(PAST)
assert counts == {"c1": 3, "c2": 1, "c3": 1} and invalid == 1, (counts, invalid)
assert not admin.check_vote_integrity()[0]
c = sqlite3.connect(db); c.execute("DELETE FROM votes WHERE vote_id = 'copied-row'"); c.commit(); c.close()
print("5 copied vote row ignored in the count and reported by the integrity check OK")

# 6 a deleted vote is reported by the integrity check
c = sqlite3.connect(db)
c.execute("DELETE FROM votes WHERE vote_id = (SELECT vote_id FROM votes LIMIT 1)")
c.commit(); c.close()
ok, msg = admin.check_vote_integrity()
assert not ok and "4 votes stored but 5 students voted" in msg, msg
print("6 deleted vote reported by the integrity check OK")

print("ALL TESTS PASSED")
