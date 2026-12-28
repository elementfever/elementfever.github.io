"""Open or seal the encrypted build files for fitness.html (tools/fitness.enc).

Usage: SIRO_USER=... SIRO_PASS=... python3 -I fitness_bundle.py open|seal <private dir outside the repo>
Same encryption as siro.html. The opened files are private: never commit them.
"""
import base64, json, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

NAMES = ("build_fitness.py", "fitness-page.html", "note-lifts-base.json")
mode, folder = sys.argv[1:3]
here = os.path.dirname(os.path.abspath(__file__))
enc = os.path.join(here, "fitness.enc")
if os.path.realpath(folder).startswith(os.path.realpath(os.path.dirname(here)) + os.sep):
    sys.exit("choose a folder outside the repo")

def key(salt):
    cred = os.environ["SIRO_USER"].strip().lower() + ":" + os.environ["SIRO_PASS"]
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000).derive(cred.encode())

if mode == "seal":
    body = json.dumps({n: open(os.path.join(folder, n), encoding="utf-8").read() for n in NAMES}).encode()
    salt, iv = os.urandom(16), os.urandom(12)
    parts = {"salt": salt, "iv": iv, "ct": AESGCM(key(salt)).encrypt(iv, body, None)}
    json.dump({k: base64.b64encode(v).decode() for k, v in parts.items()}, open(enc, "w"))
elif mode == "open":
    p = {k: base64.b64decode(v) for k, v in json.load(open(enc)).items()}
    files = json.loads(AESGCM(key(p["salt"])).decrypt(p["iv"], p["ct"], None))
    os.makedirs(folder, exist_ok=True)
    for n in NAMES:
        open(os.path.join(folder, n), "w", encoding="utf-8").write(files[n])
else:
    sys.exit("mode is open or seal")
print(mode, "ok")
