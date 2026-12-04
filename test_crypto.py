import os, base64, tempfile, shutil
import crypto
from crypto import get_encryption_key, encrypt_vote, decrypt_vote

orig_dir = os.getcwd()                                   # remember where we started
tmp = tempfile.mkdtemp(); os.chdir(tmp)
os.environ.pop("VOTING_AES_KEY", None)

key = get_encryption_key()
assert len(key) == 32 and os.path.exists("voting_aes.key")
assert get_encryption_key() == key                       # نفس المفتاح بعد إعادة الاستدعاء

c, n = encrypt_vote("c1", key)
assert decrypt_vote(c, n, key) == "c1";                  print("1 round-trip OK")

c2, n2 = encrypt_vote("c1", key)
assert (c, n) != (c2, n2);                               print("2 same vote -> different ciphertext OK")

bad = bytearray(base64.b64decode(c)); bad[0] ^= 1
try: decrypt_vote(base64.b64encode(bytes(bad)).decode(), n, key); raise SystemExit("FAIL")
except ValueError: print("3 tampering detected OK")

try: decrypt_vote(c, n, os.urandom(32)); raise SystemExit("FAIL")
except ValueError: print("4 wrong key rejected OK")

for bad_id in ["", "   ", None]:
    try: encrypt_vote(bad_id, key); raise SystemExit("FAIL")
    except ValueError: pass
print("5 invalid input rejected OK")

os.environ["VOTING_AES_KEY"] = base64.b64encode(os.urandom(32)).decode()
assert get_encryption_key() != key;                      print("6 env var priority OK")

os.chdir(orig_dir)                                       # leave the temp folder first (needed on Windows)
shutil.rmtree(tmp)
print("ALL TESTS PASSED")
 
