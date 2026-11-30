"""
admin.py
Member 5 - Decryption, Results & Administration

Implements the agreed functions from contracts.py:
    authenticate_admin(username, password) -> (bool, str)
    tally_votes()                          -> {candidate_id: count}
    determine_winner(vote_counts)          -> "c1" | "TIE:c1,c2" | "NO_VOTES"

Design notes
- tally_votes() refuses to run while voting is still open (PermissionError).
- Each vote is decrypted with AES-GCM. A tampered / corrupted / wrong-key vote
  raises ValueError in crypto.decrypt_vote; it is counted as INVALID and skipped
  instead of crashing the count.
- A vote for an unknown candidate id is also counted as invalid.
- The votes table has no identity, so the admin sees decrypted choices only,
  never who cast them.
- The admin never writes to the votes table (read-only access).

Run from the project folder:
    python admin.py --create-admin        (one-time: create the admin account)
    python admin.py                       (admin menu)
    python admin.py --deadline 2020-01-01T00:00:00+03:00   (demo: voting closed)
"""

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

# ---------------------------------------------------------------- passwords
# NOTE: must match the hashing used by the member who creates student accounts.
# Format: pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>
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


# ---------------------------------------------------------------- admin accounts
def create_admin(username: str, password: str) -> tuple[bool, str]:
    """Create an admin account (stores only a salted PBKDF2 hash)."""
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
    """Verify admin credentials. Same message for unknown user / wrong password."""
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

    # Run a hash even for unknown users so response time does not reveal them.
    stored = row[0] if row else hash_password("dummy", b"0" * 16)
    ok = verify_password(password, stored)
    if row is not None and ok:
        return True, "Admin authenticated successfully."
    return False, generic


# ---------------------------------------------------------------- tally
def _require_key_present() -> None:
    """
    crypto.get_encryption_key() silently CREATES a new key if none exists.
    At counting time that would make every vote undecryptable, so we refuse.
    """
    if not os.environ.get(KEY_ENV_VAR) and not os.path.exists(KEY_FILE):
        raise FileNotFoundError(
            f"Encryption key not found ({KEY_FILE} / ${KEY_ENV_VAR}). "
            "Run from the folder that holds the key file."
        )


def tally_votes_detailed(deadline_iso: str = VOTING_DEADLINE_ISO) -> tuple[dict[str, int], int]:
    """Return ({candidate_id: count}, invalid_vote_count). Raises PermissionError if open."""
    if is_voting_open(deadline_iso):
        raise PermissionError("Voting is still open. Counting is only allowed after the deadline.")

    _require_key_present()
    key = get_encryption_key()

    counts = {c["id"]: 0 for c in list_candidates()}   # candidates with 0 votes still appear
    invalid = 0

    conn = sqlite3.connect(DB_FILE)
    try:
        rows = conn.execute("SELECT ciphertext_b64, nonce_b64 FROM votes").fetchall()
    finally:
        conn.close()

    seen_nonces = set()
    for ciphertext_b64, nonce_b64 in rows:
        # Each real vote has its own random nonce. A repeated nonce means the row
        # was copied (replayed) inside the database, so only the first one counts.
        if nonce_b64 in seen_nonces:
            invalid += 1
            continue
        seen_nonces.add(nonce_b64)
        try:
            candidate_id = decrypt_vote(ciphertext_b64, nonce_b64, key)
        except ValueError:          # tampered / corrupted / wrong key
            invalid += 1
            continue
        if candidate_id in counts:
            counts[candidate_id] += 1
        else:                        # decrypts fine but not a known candidate
            invalid += 1
    return counts, invalid


def tally_votes(deadline_iso: str = VOTING_DEADLINE_ISO) -> dict[str, int]:
    """Contract function: decrypt all votes after closing and return counts per candidate."""
    return tally_votes_detailed(deadline_iso)[0]


def determine_winner(vote_counts: dict[str, int]) -> str:
    """
    Returns:
        "c1"          single winner
        "TIE:c1,c2"   two or more candidates share the top count
        "NO_VOTES"    no valid votes at all
    """
    if not vote_counts:
        return "NO_VOTES"
    top = max(vote_counts.values())
    if top == 0:
        return "NO_VOTES"
    leaders = sorted(cid for cid, n in vote_counts.items() if n == top)
    return leaders[0] if len(leaders) == 1 else "TIE:" + ",".join(leaders)


def check_vote_integrity() -> tuple[bool, str]:
    """Votes stored must equal students marked as voted; otherwise votes were added or deleted."""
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


# ---------------------------------------------------------------- CLI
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
        print(f"[DENIED] {e}")
        return
    except (FileNotFoundError, sqlite3.Error) as e:
        print(f"[ERROR] {e}")
        return
    print("\n--- Results ---")
    for cid, n in sorted(counts.items()):
        print(f"  {_name_of(cid)}: {n}")
    print(f"  Invalid / tampered votes ignored: {invalid}")
    print(_winner_text(determine_winner(counts)))
    ok, msg = check_vote_integrity()
    print(("[OK] " if ok else "[ALERT] ") + msg)


def run_cli(deadline_iso: str = VOTING_DEADLINE_ISO) -> None:
    print("=== Secure Classroom Voting - Admin ===")
    for _ in range(3):
        user = input("Admin username: ").strip()
        ok, msg = authenticate_admin(user, getpass.getpass("Password: "))
        print(("[OK] " if ok else "[REJECTED] ") + msg)
        if ok:
            break
    else:
        print("Too many failed attempts.")
        return

    while True:
        print("\n1. Count votes and show results\n2. Exit")
        choice = input("Choose: ").strip()
        if choice == "1":
            _show_results(deadline_iso)
        elif choice == "2":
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
        print(msg)
        sys.exit(0 if ok else 1)
    run_cli(args.deadline)
