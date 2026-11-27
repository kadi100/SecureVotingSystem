import hashlib
import sqlite3
import threading
from contracts import DB_FILE, VOTING_DEADLINE_ISO, is_voting_open

# Thread lock to prevent race conditions during simultaneous submissions
_vote_lock = threading.Lock()


def hash_token(raw_token: str) -> str:
    """Return the SHA-256 hex digest of the raw voting token."""
    if not raw_token or not isinstance(raw_token, str):
        return ""
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def validate_and_consume_token(
    raw_token: str,
    ciphertext_b64: str,
    nonce_b64: str,
    deadline_iso: str = VOTING_DEADLINE_ISO,
) -> tuple[bool, str]:
    """
    Validate the voting deadline and token hash, prevent duplicate or simultaneous
    submissions, mark the token as used, and store the encrypted vote atomically.
    """
    # 1. Reject votes submitted after the voting deadline
    if not is_voting_open(deadline_iso):
        return False, "Voting deadline has passed. Submission rejected."

    # 2. Validate non-empty token and compute its SHA-256 hash
    if not raw_token or not raw_token.strip():
        return False, "Invalid voting token."

    t_hash = hash_token(raw_token)

    # 3. Execute validation, token invalidation, and vote storage as a single atomic operation
    with _vote_lock:
        conn = sqlite3.connect(DB_FILE)
        try:
            # BEGIN IMMEDIATE acquires a reserved write lock to prevent concurrent modifications
            conn.execute("BEGIN IMMEDIATE")
            cursor = conn.cursor()

            # Look up the token using its hash only (preserving ballot anonymity)
            cursor.execute(
                "SELECT is_eligible, is_used FROM students WHERE token_hash = ?",
                (t_hash,),
            )
            row = cursor.fetchone()

            if row is None:
                conn.rollback()
                return False, "Invalid or unregistered voting token."

            is_eligible, is_used = row

            if is_eligible != 1:
                conn.rollback()
                return False, "Student is not eligible to vote."

            if is_used == 1:
                conn.rollback()
                return False, "Duplicate vote rejected: This token has already been used."

            # Mark the token as used
            cursor.execute(
                "UPDATE students SET is_used = 1 WHERE token_hash = ?",
                (t_hash,),
            )

            # Store the encrypted vote in a separate table without any student or token identifier
            cursor.execute(
                "INSERT INTO votes (ciphertext_b64, nonce_b64) VALUES (?, ?)",
                (ciphertext_b64, nonce_b64),
            )

            # Commit both operations together atomically
            conn.commit()
            return True, "Vote validated and recorded successfully."

        except sqlite3.Error as e:
            conn.rollback()
            return False, f"Database error while recording vote: {str(e)}"
        finally:
            conn.close()