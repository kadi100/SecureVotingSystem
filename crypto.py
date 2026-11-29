"""
crypto.py
المسؤولة: عضو 3 - AES Encryption & Vote Privacy

يطبّق الدوال المتفق عليها في contracts.py:
    get_encryption_key() -> bytes
    encrypt_vote(candidate_id, key) -> (ciphertext_b64, nonce_b64)
    decrypt_vote(ciphertext_b64, nonce_b64, key) -> candidate_id

الخوارزمية: AES-256-GCM (مكتبة cryptography).
GCM يوفّر سرية + سلامة (Authenticated Encryption): أي تعديل على النص المشفر
أو الـ nonce يفشل عند فك التشفير بدل أن يُنتج صوتاً مزوّراً.

إدارة المفتاح:
    - التوليد : 32 بايت عشوائية من os.urandom (CSPRNG) عبر AESGCM.generate_key.
    - الحفظ   : ملف مستقل voting_aes.key (Base64) خارج voting_system.db،
                أو متغير البيئة VOTING_AES_KEY (له الأولوية).
    - الوصول  : get_encryption_key() فقط؛ تستدعيها submit_vote (للتشفير)
                و tally_votes (لفك التشفير بعد الإغلاق، من المسؤول).
"""

import base64
import binascii
import os
import stat

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_FILE = "voting_aes.key"          # يجب ألا يُرفع على GitHub / Blackboard مع قاعدة البيانات
KEY_ENV_VAR = "VOTING_AES_KEY"       # بديل: المفتاح بصيغة Base64 في متغير بيئة
KEY_SIZE_BYTES = 32                  # AES-256
NONCE_SIZE_BYTES = 12                # الحجم الموصى به لـ GCM (96 bit)
_AAD = b"secure-classroom-voting-v1" # بيانات مصادقة إضافية (ليست سرية، مربوطة بالتطبيق)


# ---------------------------------------------------------------- المفتاح
def _decode_key(key_b64: str) -> bytes:
    try:
        key = base64.b64decode(key_b64.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Encryption key is not valid Base64.") from exc
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError(f"Encryption key must be {KEY_SIZE_BYTES} bytes (AES-256).")
    return key


def generate_key_file(path: str = KEY_FILE) -> bytes:
    """تولّد مفتاح AES-256 عشوائياً وتحفظه في ملف بصلاحيات المالك فقط."""
    key = AESGCM.generate_key(bit_length=256)
    # O_EXCL: لا نكتب فوق مفتاح موجود (فقدانه = فقدان كل الأصوات)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(base64.b64encode(key).decode("ascii"))
    return key


def get_encryption_key() -> bytes:
    """
    تسترجع مفتاح AES (32 bytes) من مصدر خارج جدول الأصوات:
      1) متغير البيئة VOTING_AES_KEY إن وُجد
      2) وإلا ملف voting_aes.key (يُنشأ تلقائياً أول مرة)
    """
    env_value = os.environ.get(KEY_ENV_VAR)
    if env_value:
        return _decode_key(env_value)

    if not os.path.exists(KEY_FILE):
        try:
            return generate_key_file(KEY_FILE)
        except FileExistsError:   # عملية أخرى أنشأته للتو
            pass
    with open(KEY_FILE, "r", encoding="utf-8") as f:
        return _decode_key(f.read())


# ---------------------------------------------------------------- التشفير
def encrypt_vote(candidate_id: str, key: bytes) -> tuple[str, str]:
    """تُشفّر candidate_id وترجع (ciphertext_b64, nonce_b64)."""
    if not isinstance(candidate_id, str) or not candidate_id.strip():
        raise ValueError("candidate_id must be a non-empty string.")
    if len(key) != KEY_SIZE_BYTES:
        raise ValueError("Invalid AES key length.")

    nonce = os.urandom(NONCE_SIZE_BYTES)  # nonce جديد عشوائي لكل صوت (لا يتكرر مع نفس المفتاح)
    ciphertext = AESGCM(key).encrypt(nonce, candidate_id.strip().encode("utf-8"), _AAD)
    return (
        base64.b64encode(ciphertext).decode("ascii"),
        base64.b64encode(nonce).decode("ascii"),
    )


def decrypt_vote(ciphertext_b64: str, nonce_b64: str, key: bytes) -> str:
    """تفك تشفير الصوت وترجع candidate_id. ترفع ValueError إذا كان الصوت معدّلاً/تالفاً."""
    try:
        ciphertext = base64.b64decode(ciphertext_b64, validate=True)
        nonce = base64.b64decode(nonce_b64, validate=True)
        return AESGCM(key).decrypt(nonce, ciphertext, _AAD).decode("utf-8")
    except (InvalidTag, binascii.Error, ValueError) as exc:
        raise ValueError("Vote could not be decrypted (wrong key or tampered data).") from exc
