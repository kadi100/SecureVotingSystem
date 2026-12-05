import hashlib
import sqlite3
import threading
from contracts import DB_FILE, VOTING_DEADLINE_ISO, is_voting_open

_vote_lock = threading.Lock()


def hash_token(raw_token: str) -> str:
    if not raw_token or not isinstance(raw_token, str):
        return ""
    return hashlib.sha256(raw_token.strip().encode("utf-8")).hexdigest()


def validate_and_consume_token(
    raw_token: str,
    ciphertext_b64: str,
    nonce_b64: str,
    deadline_iso: str = VOTING_DEADLINE_ISO,
) -> tuple[bool, str]:
    
    if not is_voting_open(deadline_iso):
        return False, "Voting deadline has passed. Submission rejected."

    if not raw_token or not raw_token.strip():
        return False, "Invalid voting token."

    t_hash = hash_token(raw_token)

    with _vote_lock:
        conn = sqlite3.connect(DB_FILE)
        try:
            conn.execute("BEGIN IMMEDIATE")
            cursor = conn.cursor()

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

            cursor.execute(
                "UPDATE students SET is_used = 1 WHERE token_hash = ?",
                (t_hash,),
            )

            cursor.execute(
                "INSERT INTO votes (ciphertext_b64, nonce_b64) VALUES (?, ?)",
                (ciphertext_b64, nonce_b64),
            )

            conn.commit()
            return True, "Vote validated and recorded successfully."

        except sqlite3.Error as e:
            conn.rollback()
            return False, f"Database error while recording vote: {str(e)}"
        finally:
            conn.close()