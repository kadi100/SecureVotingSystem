import argparse
import getpass
import hashlib
import hmac
import os
import secrets
import sqlite3
import sys

from contracts import DB_FILE, VOTING_DEADLINE_ISO, is_voting_open
from crypto import KEY_ENV_VAR, KEY_FILE, decrypt_vote, get_encryption_key
from voting import list_candidates


_PBKDF2_ITERATIONS = 200_000


def hash_password(password: str, salt: bytes | None = None,
                  iterations: int = _PBKDF2_ITERATIONS) -> str:
    salt = salt if salt is not None else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_hex, hash_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters)
        )
        return hmac.compare_digest(candidate.hex(), hash_hex)
    except (ValueError, TypeError):
        return False


def create_admin(username: str, password: str) -> tuple[bool, str]:
    if not username or not username.strip() or not password:
        return False, "Username and password are required."
    conn = sqlite3.connect(DB_FILE)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS admins ("
            "username TEXT PRIMARY KEY, password_hash TEXT NOT NULL)"
        )
        conn.execute("INSERT INTO admins VALUES (?, ?)",
                     (username.strip(), hash_password(password)))
        conn.commit()
        return True, "Admin account created."
    except sqlite3.IntegrityError:
        return False, "Admin already exists."
    finally:
        conn.close()


def authenticate_admin(username: str, password: str) -> tuple[bool, str]:
    generic = "Invalid admin username or password."
    if not isinstance(username, str) or not isinstance(password, str) \
            or not username.strip() or not password:
        return False, generic
    conn = sqlite3.connect(DB_FILE)
    try:
        row = conn.execute("SELECT password_hash FROM admins WHERE username = ?",
                           (username.strip(),)).fetchone()
    except sqlite3.Error:
        return False, generic
    finally:
        conn.close()

    stored = row[0] if row else hash_password("dummy", b"0" * 16)
    ok = verify_password(password, stored)
    if row is not None and ok:
        return True, "Admin authenticated successfully."
    return False, generic


def _require_key_present() -> None:
    if not os.environ.get(KEY_ENV_VAR) and not os.path.exists(KEY_FILE):
        raise FileNotFoundError(
            f"Encryption key not found ({KEY_FILE} / ${KEY_ENV_VAR}). "
            "Run from the folder that holds the key file."
        )


def tally_votes_detailed(deadline_iso: str = VOTING_DEADLINE_ISO) -> tuple[dict[str, int], int]:
    if is_voting_open(deadline_iso):
        raise PermissionError("Voting is still open. Counting is only allowed after the deadline.")

    _require_key_present()
    key = get_encryption_key()

    counts = {c["id"]: 0 for c in list_candidates()}
    invalid = 0

    conn = sqlite3.connect(DB_FILE)
    try:
        rows = conn.execute("SELECT ciphertext_b64, nonce_b64 FROM votes").fetchall()
    finally:
        conn.close()

    seen_nonces = set()
    for ciphertext_b64, nonce_b64 in rows:
        if nonce_b64 in seen_nonces:
            invalid += 1
            continue
        seen_nonces.add(nonce_b64)
        try:
            candidate_id = decrypt_vote(ciphertext_b64, nonce_b64, key)
        except ValueError:
            invalid += 1
            continue
        if candidate_id in counts:
            counts[candidate_id] += 1
        else:
            invalid += 1
    return counts, invalid


def tally_votes(deadline_iso: str = VOTING_DEADLINE_ISO) -> dict[str, int]:
    return tally_votes_detailed(deadline_iso)[0]


def determine_winner(vote_counts: dict[str, int]) -> str:
    if not vote_counts:
        return "NO_VOTES"
    top = max(vote_counts.values())
    if top == 0:
        return "NO_VOTES"
    leaders = sorted(cid for cid, n in vote_counts.items() if n == top)
    return leaders[0] if len(leaders) == 1 else "TIE:" + ",".join(leaders)


def check_vote_integrity() -> tuple[bool, str]:
    conn = sqlite3.connect(DB_FILE)
    try:
        votes = conn.execute("SELECT COUNT(*) FROM votes").fetchone()[0]
        voted = conn.execute("SELECT COUNT(*) FROM students WHERE is_used = 1").fetchone()[0]
    except sqlite3.Error as e:
        return False, f"Integrity check could not run: {e}"
    finally:
        conn.close()
    if votes == voted:
        return True, f"Integrity check OK: {votes} votes = {voted} students who voted."
    return False, (f"WARNING: {votes} votes stored but {voted} students voted. "
                   "Votes may have been deleted or added outside the system.")


def _name_of(candidate_id: str) -> str:
    return next((c["name"] for c in list_candidates() if c["id"] == candidate_id), candidate_id)


def _winner_text(result: str) -> str:
    if result == "NO_VOTES":
        return "No valid votes were cast."
    if result.startswith("TIE:"):
        names = ", ".join(_name_of(c) for c in result[4:].split(","))
        return f"TIE between: {names}"
    return f"Winner: {_name_of(result)}"


def _show_results(deadline_iso: str) -> None:
    try:
        counts, invalid = tally_votes_detailed(deadline_iso)
    except PermissionError as e:
        print("\n" + "-" * 48)
        print(f"[DENIED] {e}")
        print("-" * 48)
        return
    except (FileNotFoundError, sqlite3.Error) as e:
        print("\n" + "-" * 48)
        print(f"[ERROR] {e}")
        print("-" * 48)
        return

    print("\n" + "=" * 48)
    print("               ELECTION RESULTS")
    print("=" * 48)
    for cid, n in sorted(counts.items()):
        print(f"  {_name_of(cid):<20} : {n} vote(s)")
    print("-" * 48)
    print(f"  Invalid / tampered   : {invalid}")
    print(f"  {_winner_text(determine_winner(counts))}")
    print("-" * 48)
    ok, msg = check_vote_integrity()
    print(("[OK] " if ok else "[ALERT] ") + msg)
    print("=" * 48)


def run_cli(deadline_iso: str = VOTING_DEADLINE_ISO) -> None:
    print("\n" + "=" * 48)
    print("    SECURE CLASSROOM VOTING - ADMIN PANEL")
    print("=" * 48)
    for _ in range(3):
        user = input("Admin username : ").strip()
        ok, msg = authenticate_admin(user, getpass.getpass("Password       : "))
        print("-" * 48)
        print(("[OK] " if ok else "[REJECTED] ") + msg)
        print("-" * 48)
        if ok:
            break
    else:
        print("Too many failed attempts.")
        return

    while True:
        print("\n" + "-" * 48)
        print("  [1] Count votes and show results")
        print("  [2] Exit")
        print("-" * 48)
        choice = input("Choose: ").strip()
        if choice == "1":
            _show_results(deadline_iso)
        elif choice == "2":
            print()
            return
        else:
            print("Invalid choice.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Secure Classroom Voting - admin interface")
    parser.add_argument("--deadline", default=VOTING_DEADLINE_ISO)
    parser.add_argument("--create-admin", action="store_true", help="create an admin account")
    args = parser.parse_args()
    if args.create_admin:
        u = input("New admin username: ").strip()
        ok, msg = create_admin(u, getpass.getpass("New admin password: "))
        print("-" * 48)
        print(msg)
        print("-" * 48)
        sys.exit(0 if ok else 1)
    run_cli(args.deadline)