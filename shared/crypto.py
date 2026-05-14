"""
shared/crypto.py – Cryptographic primitives for SecureChat
===========================================================
Primitives used:
  • Passwords  : PBKDF2-HMAC-SHA256
  • Symmetric  : AES-256-GCM  (confidentiality + integrity + auth-tag)
  • Asymmetric : Ed25519 signing (non-repudiation)
  • Nonce      : 96-bit random  (GCM recommended size)
  • Session ID : 128-bit random
"""

import os, json, time, hmac, hashlib, base64, struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ── Constants ─────────────────────────────────────────────────────────────────
NONCE_LEN   = 12   # bytes – AES-GCM
KEY_LEN     = 32   # bytes – AES-256
SALT_LEN    = 32   # bytes – password hash salt
PBKDF2_ITER = 260_000
MAX_MSG_LEN = 65_000   # bytes – safety cap for UDP payload


# ── Password hashing ──────────────────────────────────────────────────────────

def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    """Return (hash, salt).  Store both; verify with verify_password()."""
    if salt is None:
        salt = os.urandom(SALT_LEN)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(),
                     length=KEY_LEN,
                     salt=salt,
                     iterations=PBKDF2_ITER)
    pw_hash = kdf.derive(password.encode())
    return pw_hash, salt


def verify_password(password: str, stored_hash: bytes, salt: bytes) -> bool:
    computed, _ = hash_password(password, salt)
    return hmac.compare_digest(computed, stored_hash)


# ── AES-256-GCM ───────────────────────────────────────────────────────────────

def aes_gcm_encrypt(key: bytes, plaintext: bytes,
                    aad: bytes = b"") -> bytes:
    """Return nonce || ciphertext+tag (12 + len(pt) + 16 bytes)."""
    nonce = os.urandom(NONCE_LEN)
    ct    = AESGCM(key).encrypt(nonce, plaintext, aad or None)
    return nonce + ct


def aes_gcm_decrypt(key: bytes, blob: bytes,
                    aad: bytes = b"") -> bytes:
    """Inverse of aes_gcm_encrypt.  Raises on tamper/wrong key."""
    nonce, ct = blob[:NONCE_LEN], blob[NONCE_LEN:]
    return AESGCM(key).decrypt(nonce, ct, aad or None)


# ── Ed25519 Signing (Non-repudiation) ────────────────────────────────────────

def gen_ed25519_keypair():
    priv = Ed25519PrivateKey.generate()
    pub  = priv.public_key()
    return priv, pub


def ed25519_priv_to_bytes(priv) -> bytes:
    return priv.private_bytes(serialization.Encoding.Raw,
                              serialization.PrivateFormat.Raw,
                              serialization.NoEncryption())


def ed25519_pub_to_bytes(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw,
                            serialization.PublicFormat.Raw)


def ed25519_priv_from_bytes(raw: bytes):
    return Ed25519PrivateKey.from_private_bytes(raw)


def ed25519_pub_from_bytes(raw: bytes):
    return Ed25519PublicKey.from_public_bytes(raw)


def sign(priv, data: bytes) -> bytes:
    return priv.sign(data)


def verify_sig(pub, sig: bytes, data: bytes) -> bool:
    try:
        pub.verify(sig, data)
        return True
    except Exception:
        return False


# ── Packet framing ────────────────────────────────────────────────────────────

def encode_packet(obj: dict) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


def decode_packet(raw: bytes) -> dict:
    return json.loads(raw.decode())


# ── Utilities ─────────────────────────────────────────────────────────────────

def b64e(b: bytes) -> str:  return base64.b64encode(b).decode()
def b64d(s: str)  -> bytes: return base64.b64decode(s)

def new_msg_id() -> str:
    return base64.b64encode(os.urandom(12)).decode()

def now_ms() -> int:
    return int(time.time() * 1000)
