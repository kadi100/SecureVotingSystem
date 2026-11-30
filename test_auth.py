"""
test_auth.py - tests for authentication and token generation (Member 1).
Self-contained: builds its own temporary database.
Run from the project folder:  python test_auth.py
"""
import os
import sqlite3
import sys
import tempfile
import threading

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJECT_DIR)

import auth
import token_validation

tmp = tempfile.mkdtemp()
os.chdir(tmp)
auth.DB_FILE = os.path.join(tmp, "test.db")
auth.seed_demo_students()


def column(student_id, col):
    c = sqlite3.connect(auth.DB_FILE)
    v = c.execute(f"SELECT {col} FROM students WHERE student_id=?", (student_id,)).fetchone()[0]
    c.close()
    return v


# 1 simulated accounts created, passwords stored as salted hashes only
c = sqlite3.connect(auth.DB_FILE)
assert c.execute("SELECT COUNT(*) FROM students").fetchone()[0] == len(auth.DEMO_STUDENTS)
c.close()
stored = column("441100001", "password_hash")
assert "Pass@1001" not in stored and stored.startswith("pbkdf2_sha256$")
assert auth.hash_password("x") != auth.hash_password("x")          # random salt
assert not auth.create_student("441100001", "again")[0]            # no duplicates
print("1 simulated accounts, salted password hashes OK")

# 2 login
assert auth.authenticate_student("441100001", "Pass@1001")[0]
assert auth.authenticate_student(" 441100001 ", "Pass@1001")[0]    # spaces ignored
print("2 correct login accepted OK")

# 3 wrong password and unknown id give the SAME message
ok1, m1 = auth.authenticate_student("441100001", "wrong")
ok2, m2 = auth.authenticate_student("999999999", "Pass@1001")
assert not ok1 and not ok2 and m1 == m2 == auth.MSG_LOGIN_FAIL
assert not auth.authenticate_student("", "")[0]
assert not auth.authenticate_student(None, None)[0]
print("3 wrong / unknown / empty rejected, same message OK")

# 4 ineligible student cannot log in to vote or get a token
assert auth.authenticate_student("441100006", "Pass@1006") == (False, auth.MSG_NOT_ELIGIBLE)
assert auth.generate_voting_token("441100006") == (False, None)
print("4 ineligible student rejected OK")

# 5 token issued; only its SHA-256 hash is stored, via the shared hash_token
ok, token = auth.generate_voting_token("441100001")
assert ok and len(token) >= 40
stored = column("441100001", "token_hash")
assert stored != token and token not in stored
assert stored == token_validation.hash_token(token) and len(stored) == 64
print("5 random token issued, only SHA-256 hash stored OK")

# 6 one token per student, and tokens differ between students
assert auth.generate_voting_token("441100001") == (False, None)
_, t2 = auth.generate_voting_token("441100002")
assert t2 != token
assert auth.generate_voting_token("000000000") == (False, None)
print("6 one token per student, unique tokens OK")

# 7 simultaneous token requests for the same student -> exactly one token
results = []
barrier = threading.Barrier(15)
def worker():
    barrier.wait()
    results.append(auth.generate_voting_token("441100003")[0])
threads = [threading.Thread(target=worker) for _ in range(15)]
[t.start() for t in threads]; [t.join() for t in threads]
assert results.count(True) == 1
print("7 15 simultaneous token requests -> exactly 1 issued OK")

# 8 student who already voted cannot log in again
c = sqlite3.connect(auth.DB_FILE)
c.execute("UPDATE students SET is_used=1 WHERE student_id='441100002'"); c.commit(); c.close()
assert auth.authenticate_student("441100002", "Pass@1002") == (False, auth.MSG_ALREADY_VOTED)
print("8 already-voted student rejected OK")

# 9 lost token: reissue gives a new token, the OLD one stops working
token_validation.DB_FILE = auth.DB_FILE
FUTURE = "2099-01-01T00:00:00+03:00"
ok, old = auth.generate_voting_token("441100004")
ok, new = auth.reissue_voting_token("441100004")
assert ok and new != old
assert column("441100004", "token_hash") == token_validation.hash_token(new)
assert not token_validation.validate_and_consume_token(old, "x", "y", FUTURE)[0]
assert token_validation.validate_and_consume_token(new, "x", "y", FUTURE)[0]
print("9 reissue: old token revoked, new token works OK")

# 10 no reissue after voting, for ineligible, or without a first token
assert auth.reissue_voting_token("441100004") == (False, None)   # just voted
assert auth.reissue_voting_token("441100006") == (False, None)   # not eligible
assert auth.reissue_voting_token("441100005") == (False, None)   # never had a token
assert auth.reissue_voting_token("000000000") == (False, None)   # unknown
print("10 reissue refused after voting / ineligible / no token OK")

# 11 simultaneous reissue requests -> only ONE token is valid at the end
#    (each request may get a token, but every newer one revokes the older ones)
ok, first = auth.generate_voting_token("441100005")
results = []
barrier = threading.Barrier(15)
def reissue_worker():
    barrier.wait()
    results.append(auth.reissue_voting_token("441100005"))
threads = [threading.Thread(target=reissue_worker) for _ in range(15)]
[t.start() for t in threads]; [t.join() for t in threads]
issued = [first] + [tok for ok, tok in results if ok]
stored = column("441100005", "token_hash")
valid = [t for t in issued if token_validation.hash_token(t) == stored]
assert len(valid) == 1                                     # exactly one token still valid
for t in issued:
    if t != valid[0]:                                      # every other token is rejected
        assert not token_validation.validate_and_consume_token(t, "x", "y", FUTURE)[0]
assert token_validation.validate_and_consume_token(valid[0], "x", "y", FUTURE)[0]
print(f"11 15 simultaneous reissues ({len(issued)} tokens issued) -> only 1 can vote OK")

print("ALL TESTS PASSED")
