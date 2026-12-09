import argparse
import getpass
import hashlib
import hmac
import secrets
import sqlite3

from contracts import DB_FILE
from db import init_db
from token_validation import hash_token

_PBKDF2_ITERATIONS = 200_000
_SALT_BYTES = 16
_TOKEN_BYTES = 32

MSG_LOGIN_OK = "Login successful."
MSG_LOGIN_FAIL = "Invalid student ID or password."
MSG_NOT_ELIGIBLE = "This account is not eligible to vote."
MSG_ALREADY_VOTED = "You have already voted."
MSG_EMPTY_INPUT = "Student ID and password are required."

DEMO_STUDENTS = [
    ("441100001", "Pass@1001", True),
    ("441100002", "Pass@1002", True),
    ("441100003", "Pass@1003", True),
    ("441100004", "Pass@1004", True),
    ("441100005", "Pass@1005", True),
    ("441100006", "Pass@1006", False),
]


def _connect() -> sqlite3.Connection:
    return sqlite3.connect(DB_FILE, timeout=10)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(_SALT_BYTES)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_hex, hash_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters)
        )
        return hmac.compare_digest(digest.hex(), hash_hex)
    except (ValueError, TypeError, AttributeError):
        return False


_DUMMY_HASH = hash_password("dummy-password-for-timing")


def create_student(student_id: str, password: str, is_eligible: bool = True) -> tuple[bool, str]:
    if not isinstance(student_id, str) or not student_id.strip() or not password:
        return False, MSG_EMPTY_INPUT
    conn = _connect()
    try:
        conn.execute(
            "INSERT INTO students (student_id, password_hash, is_eligible) VALUES (?, ?, ?)",
            (student_id.strip(), hash_password(password), 1 if is_eligible else 0),
        )
        conn.commit()
        return True, f"Student {student_id.strip()} created."
    except sqlite3.IntegrityError:
        return False, f"Student {student_id.strip()} already exists."
    finally:
        conn.close()


def seed_demo_students() -> None:
    init_db(DB_FILE)
    for sid, pwd, eligible in DEMO_STUDENTS:
        create_student(sid, pwd, eligible)


def authenticate_student(student_id: str, password: str) -> tuple[bool, str]:
    if not isinstance(student_id, str) or not isinstance(password, str) \
            or not student_id.strip() or not password:
        return False, MSG_EMPTY_INPUT

    conn = _connect()
    try:
        row = conn.execute(
            "SELECT password_hash, is_eligible, is_used FROM students WHERE student_id = ?",
            (student_id.strip(),),
        ).fetchone()
    except sqlite3.Error:
        return False, MSG_LOGIN_FAIL
    finally:
        conn.close()

    if row is None:
        verify_password(password, _DUMMY_HASH)
        return False, MSG_LOGIN_FAIL
    password_hash, is_eligible, is_used = row
    if not verify_password(password, password_hash):
        return False, MSG_LOGIN_FAIL
    if is_eligible != 1:
        return False, MSG_NOT_ELIGIBLE
    if is_used == 1:
        return False, MSG_ALREADY_VOTED
    return True, MSG_LOGIN_OK


def generate_voting_token(student_id: str) -> tuple[bool, str | None]:
    if not isinstance(student_id, str) or not student_id.strip():
        return False, None

    raw_token = secrets.token_urlsafe(_TOKEN_BYTES)
    conn = _connect()
    try:
        cur = conn.execute(
            """
            UPDATE students
               SET token_hash = ?
             WHERE student_id = ?
               AND is_eligible = 1
               AND is_used = 0
               AND token_hash IS NULL
            """,
            (hash_token(raw_token), student_id.strip()),
        )
        conn.commit()
        if cur.rowcount != 1:
            return False, None
    except sqlite3.Error:
        return False, None
    finally:
        conn.close()
    return True, raw_token


def reissue_voting_token(student_id: str) -> tuple[bool, str | None]:
    if not isinstance(student_id, str) or not student_id.strip():
        return False, None

    conn = _connect()
    try:
        row = conn.execute(
            "SELECT token_hash FROM students WHERE student_id = ? "
            "AND is_eligible = 1 AND is_used = 0 AND token_hash IS NOT NULL",
            (student_id.strip(),),
        ).fetchone()
        if row is None:
            return False, None

        raw_token = secrets.token_urlsafe(_TOKEN_BYTES)
        cur = conn.execute(
            """
            UPDATE students
               SET token_hash = ?
             WHERE student_id = ?
               AND is_eligible = 1
               AND is_used = 0
               AND token_hash = ?
            """,
            (hash_token(raw_token), student_id.strip(), row[0]),
        )
        conn.commit()
        if cur.rowcount != 1:
            return False, None
    except sqlite3.Error:
        return False, None
    finally:
        conn.close()
    return True, raw_token


def run_cli() -> None:
    print("\n" + "=" * 48)
    print("    SECURE CLASSROOM VOTING - STUDENT LOGIN")
    print("=" * 48)
    for _ in range(3):
        sid = input("Student ID : ").strip()
        ok, msg = authenticate_student(sid, getpass.getpass("Password   : "))
        print("-" * 48)
        print(("[OK] " if ok else "[REJECTED] ") + msg)
        print("-" * 48)
        if ok:
            break
        if msg in (MSG_NOT_ELIGIBLE, MSG_ALREADY_VOTED):
            return
    else:
        print("Too many failed attempts.")
        return

    ok, token = generate_voting_token(sid)
    if not ok:
        print("A voting token was already issued for this account.")
        answer = input("Lost it? Issue a NEW token (old one stops working)? (yes/no): ")
        if answer.strip().lower() not in ("yes", "y"):
            return
        ok, token = reissue_voting_token(sid)
        if not ok:
            print("-" * 48)
            print("[REJECTED] Could not issue a new token.")
            print("-" * 48)
            return

    print("\n" + "=" * 48)
    print("Your voting token (shown ONCE - copy it now):")
    print(f"  {token}")
    print("=" * 48)
    print("Next step -> run:  python voting.py\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Secure Classroom Voting - student login")
    parser.add_argument("--seed", action="store_true",
                        help="create tables and the simulated student accounts")
    args = parser.parse_args()
    if args.seed:
        seed_demo_students()
        print("\n" + "=" * 48)
        print(f"Simulated accounts ready in {DB_FILE}:")
        print("-" * 48)
        for sid, pwd, eligible in DEMO_STUDENTS:
            print(f"  {sid} / {pwd}  |  {'eligible' if eligible else 'NOT eligible'}")
        print("=" * 48 + "\n")
    else:
        run_cli()