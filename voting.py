"""
voting.py
Member 4 - Voting Interface & Deadline

Implements the agreed functions from contracts.py:
    list_candidates()  -> list of candidates
    submit_vote(...)   -> checks deadline + candidate, encrypts, then stores
                          through the atomic validate_and_consume_token().

The CLI at the bottom only talks to submit_vote(); it never touches the
database or the encryption key, and it never knows the student's identity.

Run from the project folder:
    python voting.py
    python voting.py --deadline 2030-01-01T00:00:00+03:00   (demo: voting open)
    python voting.py --deadline 2020-01-01T00:00:00+03:00   (demo: voting closed)
"""

import argparse

from contracts import VOTING_DEADLINE_ISO, is_voting_open
from crypto import encrypt_vote, get_encryption_key
from token_validation import validate_and_consume_token

# Edit names here; ids are what gets encrypted and counted.
CANDIDATES = [
    {"id": "c1", "name": "Candidate 1"},
    {"id": "c2", "name": "Candidate 2"},
    {"id": "c3", "name": "Candidate 3"},
]


def list_candidates() -> list[dict[str, str]]:
    """Return a copy of the candidate list: [{"id": "c1", "name": "..."}, ...]."""
    return [dict(c) for c in CANDIDATES]


def submit_vote(
    raw_token: str,
    candidate_id: str,
    deadline_iso: str = VOTING_DEADLINE_ISO,
) -> tuple[bool, str]:
    """
    Order of checks:
      1. voting still open
      2. token not empty
      3. candidate exists
      4. encrypt the candidate id (AES-GCM)
      5. hand ciphertext + token to the atomic function, return its result as-is
    """
    if not is_voting_open(deadline_iso):
        return False, "Voting deadline has passed. Submission rejected."

    if not isinstance(raw_token, str) or not raw_token.strip():
        return False, "Invalid voting token."

    valid_ids = {c["id"] for c in CANDIDATES}
    if candidate_id not in valid_ids:
        return False, "Invalid candidate selection."

    try:
        ciphertext_b64, nonce_b64 = encrypt_vote(candidate_id, get_encryption_key())
    except (ValueError, OSError):
        return False, "Could not encrypt the vote. Please contact the administrator."

    return validate_and_consume_token(raw_token, ciphertext_b64, nonce_b64, deadline_iso)


# ------------------------------------------------------------------ CLI
def _ask_candidate() -> str | None:
    """Show candidates and return the chosen id, or None if the voter cancels."""
    candidates = list_candidates()
    print("\nCandidates:")
    for i, c in enumerate(candidates, start=1):
        print(f"  {i}. {c['name']}")
    while True:
        choice = input("Choose a number (or 'c' to cancel): ").strip().lower()
        if choice == "c":
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(candidates):
            return candidates[int(choice) - 1]["id"]
        print("Invalid choice, try again.")


def run_cli(deadline_iso: str = VOTING_DEADLINE_ISO) -> None:
    print("=== Secure Classroom Voting System ===")
    while True:
        if not is_voting_open(deadline_iso):
            print("\nVoting is closed. No more votes are accepted.")
            return

        token = input("\nEnter your voting token (or 'q' to quit): ").strip()
        if token.lower() == "q":
            return
        if not token:
            print("Token cannot be empty.")
            continue

        candidate_id = _ask_candidate()
        if candidate_id is None:
            print("Cancelled. Your token was not used.")
            continue

        name = next(c["name"] for c in list_candidates() if c["id"] == candidate_id)
        confirm = input(f"Confirm your vote for '{name}'? (yes/no): ").strip().lower()
        if confirm not in ("yes", "y"):
            print("Vote not submitted. Your token was not used.")
            continue

        ok, message = submit_vote(token, candidate_id, deadline_iso)
        print(("[OK] " if ok else "[REJECTED] ") + message)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Secure Classroom Voting - voter interface")
    parser.add_argument("--deadline", default=VOTING_DEADLINE_ISO,
                        help="ISO 8601 deadline, e.g. 2030-01-01T00:00:00+03:00")
    run_cli(parser.parse_args().deadline)