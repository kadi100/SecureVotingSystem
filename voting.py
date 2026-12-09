import argparse

from contracts import VOTING_DEADLINE_ISO, is_voting_open
from crypto import encrypt_vote, get_encryption_key
from token_validation import validate_and_consume_token

CANDIDATES = [
    {"id": "c1", "name": "Candidate 1"},
    {"id": "c2", "name": "Candidate 2"},
    {"id": "c3", "name": "Candidate 3"},
]


def list_candidates() -> list[dict[str, str]]:
    return [dict(c) for c in CANDIDATES]


def submit_vote(
    raw_token: str,
    candidate_id: str,
    deadline_iso: str = VOTING_DEADLINE_ISO,
) -> tuple[bool, str]:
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


def _ask_candidate() -> str | None:
    candidates = list_candidates()
    print("\n" + "-" * 48)
    print("  Candidates:")
    print("-" * 48)
    for i, c in enumerate(candidates, start=1):
        print(f"    [{i}] {c['name']}")
    print("-" * 48)
    while True:
        choice = input("Choose a number (or 'c' to cancel): ").strip().lower()
        if choice == "c":
            return None
        if choice.isdigit() and 1 <= int(choice) <= len(candidates):
            return candidates[int(choice) - 1]["id"]
        print("Invalid choice, try again.")


def run_cli(deadline_iso: str = VOTING_DEADLINE_ISO) -> None:
    print("\n" + "=" * 48)
    print("       SECURE CLASSROOM VOTING SYSTEM")
    print("=" * 48)
    while True:
        if not is_voting_open(deadline_iso):
            print("\n" + "-" * 48)
            print("Voting is closed. No more votes are accepted.")
            print("-" * 48 + "\n")
            return

        token = input("\nEnter your voting token (or 'q' to quit): ").strip()
        if token.lower() == "q":
            print()
            return
        if not token:
            print("Token cannot be empty.")
            continue

        candidate_id = _ask_candidate()
        if candidate_id is None:
            print("-" * 48)
            print("Cancelled. Your token was not used.")
            print("-" * 48)
            continue

        name = next(c["name"] for c in list_candidates() if c["id"] == candidate_id)
        confirm = input(f"Confirm your vote for '{name}'? (yes/no): ").strip().lower()
        if confirm not in ("yes", "y"):
            print("-" * 48)
            print("Vote not submitted. Your token was not used.")
            print("-" * 48)
            continue

        ok, message = submit_vote(token, candidate_id, deadline_iso)
        print("\n" + "-" * 48)
        print(("[OK] " if ok else "[REJECTED] ") + message)
        print("-" * 48)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Secure Classroom Voting - voter interface")
    parser.add_argument("--deadline", default=VOTING_DEADLINE_ISO,
                        help="ISO 8601 deadline, e.g. 2030-01-01T00:00:00+03:00")
    run_cli(parser.parse_args().deadline)