"""
contracts.py
Shared interface for the Secure Classroom Voting System (MATH319).
All modules follow the names, signatures, and schema defined here.
"""

from datetime import datetime, timezone

# 1. Shared settings
DB_FILE = "voting_system.db"
VOTING_DEADLINE_ISO = "2026-12-03T23:59:00+03:00"  # ISO 8601 with time-zone offset

# 2. Result format
# Operations that can fail return (success: bool, message: str).

# 3. Database schema (created by db.py)
# students: student_id TEXT PRIMARY KEY, password_hash TEXT NOT NULL,
#           is_eligible INTEGER NOT NULL DEFAULT 1, token_hash TEXT UNIQUE,
#           is_used INTEGER NOT NULL DEFAULT 0
# votes:    vote_id TEXT PRIMARY KEY (random), ciphertext_b64 TEXT NOT NULL,
#           nonce_b64 TEXT NOT NULL; WITHOUT ROWID; no student ID or token
# admins:   username TEXT PRIMARY KEY, password_hash TEXT NOT NULL


# 4. Agreed functions

# Authentication and tokens
def authenticate_student(student_id: str, password: str) -> tuple[bool, str]:
    raise NotImplementedError


def generate_voting_token(student_id: str) -> tuple[bool, str | None]:
    """Returns (True, raw_token) for an eligible student, or (False, None)."""
    raise NotImplementedError


def reissue_voting_token(student_id: str) -> tuple[bool, str | None]:
    """Replaces a lost, unused token; the old token stops working."""
    raise NotImplementedError


def hash_token(raw_token: str) -> str:
    """Returns the SHA-256 hex digest of the token."""
    raise NotImplementedError


def validate_and_consume_token(
    raw_token: str,
    ciphertext_b64: str,
    nonce_b64: str,
    deadline_iso: str = VOTING_DEADLINE_ISO,
) -> tuple[bool, str]:
    """Validates the token, marks it as used, and stores the vote atomically."""
    raise NotImplementedError


# Encryption
def get_encryption_key() -> bytes:
    """Returns the 32-byte AES-256 key, stored outside the database."""
    raise NotImplementedError


def encrypt_vote(candidate_id: str, key: bytes) -> tuple[str, str]:
    """Returns (ciphertext_b64, nonce_b64) using AES-256-GCM."""
    raise NotImplementedError


def decrypt_vote(ciphertext_b64: str, nonce_b64: str, key: bytes) -> str:
    """Returns the original candidate_id."""
    raise NotImplementedError


# Voting interface and deadline
def list_candidates() -> list[dict[str, str]]:
    """Returns e.g. [{"id": "c1", "name": "Candidate 1"}, ...]."""
    raise NotImplementedError


def is_voting_open(deadline_iso: str = VOTING_DEADLINE_ISO) -> bool:
    """Returns True if the current time is on or before the deadline."""
    now = datetime.now(timezone.utc)
    deadline = datetime.fromisoformat(deadline_iso)
    return now <= deadline


def submit_vote(
    raw_token: str,
    candidate_id: str,
    deadline_iso: str = VOTING_DEADLINE_ISO,
) -> tuple[bool, str]:
    """Encrypts the vote and records it through validate_and_consume_token()."""
    raise NotImplementedError


# Administration and results
def authenticate_admin(username: str, password: str) -> tuple[bool, str]:
    raise NotImplementedError


def tally_votes(deadline_iso: str = VOTING_DEADLINE_ISO) -> dict[str, int]:
    """Decrypts all votes after the deadline; returns {candidate_id: count}."""
    raise NotImplementedError


def determine_winner(vote_counts: dict[str, int]) -> str:
    """Returns the winner's candidate_id, "TIE:c1,c2", or "NO_VOTES"."""
    raise NotImplementedError


def check_vote_integrity() -> tuple[bool, str]:
    """Checks that the number of votes equals the number of students who voted."""
    raise NotImplementedError
