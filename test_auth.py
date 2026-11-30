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

print("ALL TESTS PASSED")
