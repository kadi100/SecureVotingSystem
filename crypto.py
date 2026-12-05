import base64
import binascii
import os
import stat

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_FILE = "voting_aes.key"
KEY_ENV_VAR = "VOTING_AES_KEY"
KEY_SIZE_BYTES = 32
NONCE_SIZE_BYTES = 12
_AAD = b"secure-classroom-voting-v1"


def _decode_key(key_b64: str) -> bytes:
    try:
        key = base64.b64decode(key_b64.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Encryption key is not valid Base64.") from exc
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError(f"Encryption key must be {KEY_SIZE_BYTES} bytes (AES-256).")
    return key


def generate_key_file(path: str = KEY_FILE) -> bytes:
    key = AESGCM.generate_key(bit_length=256)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(base64.b64encode(key).decode("ascii"))
    return key


def get_encryption_key() -> bytes:
    env_value = os.environ.get(KEY_ENV_VAR)
    if env_value:
        return _decode_key(env_value)

    if not os.path.exists(KEY_FILE):
        try:
            return generate_key_file(KEY_FILE)
        except FileExistsError:
            pass
    with open(KEY_FILE, "r", encoding="utf-8") as f:
        return _decode_key(f.read())


def encrypt_vote(candidate_id: str, key: bytes) -> tuple[str, str]:
    if not isinstance(candidate_id, str) or not candidate_id.strip():
        raise ValueError("candidate_id must be a non-empty string.")
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError("Invalid AES key length.")

    nonce = os.urandom(NONCE_SIZE_BYTES)
    ciphertext = AESGCM(key).encrypt(nonce, candidate_id.strip().encode("utf-8"), _AAD)
    return (
        base64.b64encode(ciphertext).decode("ascii"),
        base64.b64encode(nonce).decode("ascii"),
    )


def decrypt_vote(ciphertext_b64: str, nonce_b64: str, key: bytes) -> str:
    try:
        ciphertext = base64.b64decode(ciphertext_b64, validate=True)
        nonce = base64.b64decode(nonce_b64, validate=True)
        return AESGCM(key).decrypt(nonce, ciphertext, _AAD).decode("utf-8")
    except (InvalidTag, binascii.Error, ValueError) as exc:
        raise ValueError("Vote could not be decrypted (wrong key or tampered data).") from exc