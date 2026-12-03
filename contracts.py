"""
contracts.py
عقد العمل المشترك للمشروع (Secure Classroom Voting System).
يجب على جميع الأعضاء الالتزام بهذه الأسماء والصيغ لضمان سهولة الدمج والاختبار.
"""

from datetime import datetime, timezone

# 1. إعدادات قاعدة البيانات والوقت الموحدة
DB_FILE = "voting_system.db"
VOTING_DEADLINE_ISO = "2026-12-03T23:59:00+03:00"  # موعد إغلاق التصويت (بصيغة ISO 8601)

# 2. صيغة المخرجات الموحدة للعمليات:
# ترجع دائماً Tuple بالشكل: (success: bool, message: str)
# مثال: (True, "تم تسجيل الصوت بنجاح") أو (False, "الرمز غير صالح أو مستخدم مسبقاً")


# 3. مخطط جداول SQLite المقترح (يُنشأ في db.py):
# - جدول students:
#     student_id     TEXT PRIMARY KEY
#     password_hash  TEXT NOT NULL
#     is_eligible    INTEGER NOT NULL DEFAULT 1
#     token_hash     TEXT UNIQUE
#     is_used        INTEGER NOT NULL DEFAULT 0
#
# - جدول votes (منفصل تماماً عن الهوية والرموز لضمان الخصوصية):
#     vote_id        TEXT PRIMARY KEY (قيمة عشوائية)   # الجدول WITHOUT ROWID حتى لا يُحفظ ترتيب التصويت
#     ciphertext_b64 TEXT NOT NULL   # النص المشفر بصيغة Base64 (str)
#     nonce_b64      TEXT NOT NULL   # Nonce / IV بصيغة Base64 (str)
#
# - جدول admins:
#     username       TEXT PRIMARY KEY
#     password_hash  TEXT NOT NULL


# 4. الدوال المتفق عليها بين الوحدات:

# --- التحقق والرموز ---
def authenticate_student(student_id: str, password: str) -> tuple[bool, str]:
    raise NotImplementedError


def generate_voting_token(student_id: str) -> tuple[bool, str | None]:
    """ترجع (True, raw_token) للطالب المؤهل، أو (False, None) عند الفشل."""
    raise NotImplementedError


def hash_token(raw_token: str) -> str:
    """ترجع قيمة SHA-256 بصيغة hex (str)."""
    raise NotImplementedError


def validate_and_consume_token(
    raw_token: str,
    ciphertext_b64: str,
    nonce_b64: str,
    deadline_iso: str = VOTING_DEADLINE_ISO,
) -> tuple[bool, str]:
    """
    تتحقق من الوقت والرمز، وتمنع التكرار والتصويت المتزامن،
    وتحفظ الصوت المشفر وتحدث حالة الرمز كـ (مستخدم) في عملية ذرية واحدة.
    """
    raise NotImplementedError


# --- التشفير والخصوصية ---
def get_encryption_key() -> bytes:
    """تسترجع مفتاح AES (32 bytes لـ AES-256) من مصدر آمن خارج جدول الأصوات."""
    raise NotImplementedError


def encrypt_vote(candidate_id: str, key: bytes) -> tuple[str, str]:
    """تُشفّر اختيار المرشح وترجع (ciphertext_b64, nonce_b64)."""
    raise NotImplementedError


def decrypt_vote(ciphertext_b64: str, nonce_b64: str, key: bytes) -> str:
    """تفك تشفير الصوت وترجع candidate_id الأصلي."""
    raise NotImplementedError


# --- الواجهة والموعد النهائي ---
def list_candidates() -> list[dict[str, str]]:
    """ترجع قائمة المرشحين، مثلاً: [{"id": "c1", "name": "المرشح الأول"}, ...]."""
    raise NotImplementedError


def is_voting_open(deadline_iso: str = VOTING_DEADLINE_ISO) -> bool:
    """تقارن الوقت الحالي بموعد الإغلاق وترجع True إذا كان التصويت مفتوحاً."""
    now = datetime.now(timezone.utc)
    deadline = datetime.fromisoformat(deadline_iso)
    return now <= deadline


def submit_vote(
    raw_token: str,
    candidate_id: str,
    deadline_iso: str = VOTING_DEADLINE_ISO,
) -> tuple[bool, str]:
    """تربط التحقق من الوقت، تشفير الصوت، وتسجيله عبر الدالة الذرية."""
    raise NotImplementedError


# --- المسؤول والنتائج ---
def authenticate_admin(username: str, password: str) -> tuple[bool, str]:
    raise NotImplementedError


def tally_votes() -> dict[str, int]:
    """تفك تشفير الأصوات بعد الإغلاق وترجع قاموساً بعدد أصوات كل مرشح."""
    raise NotImplementedError


def determine_winner(vote_counts: dict[str, int]) -> str:
    """تحدد الفائز أو تعلن عن وجود تعادل."""
    raise NotImplementedError
