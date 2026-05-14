#!/usr/bin/env python3
"""
server/server.py – SecureChat UDP Server
=========================================
Handles:
  • REGISTER   – account creation (PBKDF2 password hashing)
  • LOGIN      – challenge-response auth → issues session token
  • KEY_UPLOAD – client uploads its Ed25519 public key (non-repudiation)
  • MSG        – encrypted 1-to-1 delivery
  • GROUP_*    – create / join / leave / group message
  • ACK        – delivery acknowledgement back to sender

State is in-memory only (no external DB needed for the demo).
"""

import socket, json, os, sys, time, threading, base64, hashlib, re
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from shared.crypto import (
    hash_password, verify_password, aes_gcm_encrypt, aes_gcm_decrypt,
    b64e, b64d, new_msg_id, now_ms,
    gen_ed25519_keypair, ed25519_pub_to_bytes, ed25519_priv_to_bytes,
    ed25519_pub_from_bytes, sign, verify_sig
)

HOST = "0.0.0.0"
PORT = 9999
REPLAY_WINDOW_MS   = 30_000   # reject messages older than 30 s
CHALLENGE_TTL_MS   = 60_000   # login challenge valid for 60 s
SESSION_TTL_S      = 3600     # 1 h session
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION    = 60  # seconds
USER_DB             = os.path.join("data", "users.json")


# ─────────────────────────────────────────────────────────────────────────────
# In-memory stores & Persistence
# ─────────────────────────────────────────────────────────────────────────────

def load_users() -> dict:
    if os.path.exists(USER_DB):
        try:
            with open(USER_DB, "r") as f:
                raw = json.load(f)
            res = {}
            for k, v in raw.items():
                res[k] = {
                    "pw_hash"     : b64d(v["pw_hash"]),
                    "salt"        : b64d(v["salt"]),
                    "ed_pub_bytes": b64d(v["ed_pub_bytes"]) if v.get("ed_pub_bytes") else None
                }
            return res
        except Exception as e:
            print(f"[ERR] Failed to load users.json: {e}")
    return {}


def save_users():
    os.makedirs("data", exist_ok=True)
    out = {}
    with lock:
        for k, v in users.items():
            out[k] = {
                "pw_hash"     : b64e(v["pw_hash"]),
                "salt"        : b64e(v["salt"]),
                "ed_pub_bytes": b64e(v["ed_pub_bytes"]) if v.get("ed_pub_bytes") else None
            }
    try:
        with open(USER_DB, "w") as f:
            json.dump(out, f, indent=2)
    except Exception as e:
        print(f"[ERR] Failed to save users.json: {e}")


users      = load_users()   # username → {pw_hash, salt, ed_pub_bytes}
sessions   = {}             # token   → {username, expires, addr}
groups     = {}             # gid     → {name, members: set()}
challenges = {}             # username → {nonce, expires_ms}
lockouts   = {}             # username → {fails, locked_until}

# Non-repudiation log: list of {msg_id, sender, recipient, ts, sig, payload_b64}
nr_log   = []

# Replay protection: set of seen msg_ids (within REPLAY_WINDOW_MS)
seen_ids: dict[str, int] = {}   # msg_id → ts_ms

# Per-user offline queue: username → [(addr, packet_bytes), ...]
# (simple in-memory; for demo only)
offline_queue: dict[str, list] = {}

# Server Ed25519 key (for signing its own messages)
srv_ed_priv, srv_ed_pub = gen_ed25519_keypair()
SRV_ED_PUB_B64 = b64e(ed25519_pub_to_bytes(srv_ed_pub))

lock = threading.Lock()


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def send(sock: socket.socket, addr, obj: dict):
    data = json.dumps(obj).encode()
    sock.sendto(data, addr)


def ok(sock, addr, **kw):
    send(sock, addr, {"status": "ok", **kw})


def err(sock, addr, msg: str):
    send(sock, addr, {"status": "error", "msg": msg})


def get_session(token: str):
    s = sessions.get(token)
    if s and time.time() < s["expires"]:
        return s
    return None


def purge_replay():
    """Remove old msg_ids from replay cache."""
    cutoff = now_ms() - REPLAY_WINDOW_MS
    dead = [k for k, v in seen_ids.items() if v < cutoff]
    for k in dead:
        del seen_ids[k]


def check_replay(msg_id: str, ts_ms: int) -> bool:
    """Return True if the message is fresh (not a replay)."""
    purge_replay()
    now = now_ms()
    if abs(now - ts_ms) > REPLAY_WINDOW_MS:
        return False
    if msg_id in seen_ids:
        return False
    seen_ids[msg_id] = ts_ms
    return True


# ─────────────────────────────────────────────────────────────────────────────
# Handlers
# ─────────────────────────────────────────────────────────────────────────────

def validate_password(password: str) -> tuple[bool, str]:
    if len(password) < 10:
        return False, "Password must be at least 10 characters."
    if len(password) > 128:
        return False, "Password must be at most 128 characters."
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r'\d', password):
        return False, "Password must contain at least one digit."
    if not re.search(r'[!@#$%^&*()\-_=+\[\]{}|;:\'",.<>?/\\`~]', password):
        return False, "Password must contain at least one special character."
    COMMON = {"password123", "Password1!", "Passw0rd!", "Welcome1!", "Admin1234!"}
    if password.lower() in {p.lower() for p in COMMON}:
        return False, "Password is too common."
    return True, "OK"


def handle_register(sock, addr, pkt):
    username = pkt.get("username", "").strip()
    pw       = pkt.get("password", "")
    if not username or not pw:
        return err(sock, addr, "username and password required")
    
    ok_p, reason = validate_password(pw)
    if not ok_p:
        return err(sock, addr, reason)

    with lock:
        if username in users:
            return err(sock, addr, "username taken")
        pw_hash, salt = hash_password(pw)
        users[username] = {
            "pw_hash"     : pw_hash,
            "salt"        : salt,
            "ed_pub_bytes": None,   # uploaded separately after login
        }
    save_users()
    print(f"[REG]  {username} registered from {addr}")
    ok(sock, addr, msg="registered")


def handle_login_challenge(sock, addr, pkt):
    """Step 1 of login: client requests a challenge nonce."""
    username = pkt.get("username", "").strip()
    with lock:
        if username not in users:
            return err(sock, addr, "unknown user")
        
        # Lockout check
        lo = lockouts.get(username)
        if lo and lo["locked_until"] and time.time() < lo["locked_until"]:
            rem = int(lo["locked_until"] - time.time())
            return err(sock, addr, f"Account locked. Try again in {rem}s.")

        nonce = base64.b64encode(os.urandom(32)).decode()
        challenges[username] = {
            "nonce"     : nonce,
            "expires_ms": now_ms() + CHALLENGE_TTL_MS,
        }
    ok(sock, addr, nonce=nonce, srv_ed_pub=SRV_ED_PUB_B64,
       salt=b64e(users[username]["salt"]))


def handle_login_response(sock, addr, pkt):
    """Step 2: client sends HMAC(nonce, derived_key) to prove password."""
    username = pkt.get("username", "").strip()
    response = pkt.get("response", "")   # hex HMAC
    with lock:
        if username not in users:
            return err(sock, addr, "unknown user")
        
        lo = lockouts.setdefault(username, {"fails": 0, "locked_until": None})
        if lo["locked_until"] and time.time() < lo["locked_until"]:
            rem = int(lo["locked_until"] - time.time())
            return err(sock, addr, f"Account locked. Try again in {rem}s.")

        ch = challenges.get(username)
        if not ch or now_ms() > ch["expires_ms"]:
            return err(sock, addr, "no valid challenge – request one first")

        u        = users[username]
        # Re-derive expected HMAC
        expected = __import__("hmac").new(
            u["pw_hash"], ch["nonce"].encode(), "sha256").hexdigest()
        
        if not __import__("hmac").compare_digest(expected, response):
            lo["fails"] += 1
            if lo["fails"] >= MAX_FAILED_ATTEMPTS:
                lo["locked_until"] = time.time() + LOCKOUT_DURATION
                return err(sock, addr, f"Account locked due to 5 failures. Try again in {LOCKOUT_DURATION}s.")
            return err(sock, addr, f"authentication failed. {MAX_FAILED_ATTEMPTS - lo['fails']} attempts remaining.")

        # Success
        lo["fails"] = 0
        lo["locked_until"] = None
        del challenges[username]
        token  = base64.b64encode(os.urandom(24)).decode()
        sessions[token] = {
            "username": username,
            "expires" : time.time() + SESSION_TTL_S,
            "addr"    : addr,
        }

    print(f"[LOGIN] {username} logged in from {addr}")
    ok(sock, addr, token=token, msg="authenticated")

    # Deliver any offline messages AFTER the login response
    # so the client has time to set its username/token state.
    with lock:
        queue = offline_queue.pop(username, [])
    for payload in queue:
        sock.sendto(payload, addr)


def handle_key_upload(sock, addr, pkt):
    """Client uploads its Ed25519 public key for non-repudiation."""
    token   = pkt.get("token", "")
    session = get_session(token)
    if not session:
        return err(sock, addr, "not authenticated")
    ed_pub_b64 = pkt.get("ed_pub", "")
    with lock:
        users[session["username"]]["ed_pub_bytes"] = b64d(ed_pub_b64)
    save_users()
    ok(sock, addr, msg="key stored")


def handle_msg(sock, addr, pkt):
    """
    Deliver an encrypted 1-to-1 message.
    Packet fields:
      token, msg_id, ts_ms, recipient, ciphertext_b64, sig_b64
    The ciphertext was encrypted by the client with the recipient's session key
    (negotiated out-of-band via KEY_EXCHANGE, or server-relayed).
    For simplicity the server stores ciphertext opaquely and relays it.
    """
    token   = pkt.get("token", "")
    session = get_session(token)
    if not session:
        return err(sock, addr, "not authenticated")

    sender    = session["username"]
    recipient = pkt.get("recipient", "")
    msg_id    = pkt.get("msg_id", "")
    ts_ms     = pkt.get("ts_ms", 0)
    ct_b64    = pkt.get("ciphertext", "")
    sig_b64   = pkt.get("sig", "")

    if not check_replay(msg_id, ts_ms):
        return err(sock, addr, "replay detected or message too old")

    with lock:
        if recipient not in users:
            return err(sock, addr, "unknown recipient")

        # Non-repudiation: verify sender's Ed25519 signature over
        # (msg_id || ts_ms || sender || recipient || ciphertext)
        ed_pub_bytes = users[sender].get("ed_pub_bytes")
        sig_valid    = False
        if ed_pub_bytes and sig_b64:
            signed_data = f"{msg_id}|{ts_ms}|{sender}|{recipient}|{ct_b64}".encode()
            ed_pub      = ed25519_pub_from_bytes(ed_pub_bytes)
            sig_valid   = verify_sig(ed_pub, b64d(sig_b64), signed_data)

        # Log for non-repudiation regardless (server countersigns)
        srv_signed_data = f"{msg_id}|{ts_ms}|{sender}|{recipient}|{ct_b64}".encode()
        srv_sig         = b64e(sign(srv_ed_priv, srv_signed_data))
        nr_log.append({
            "msg_id"    : msg_id,
            "sender"    : sender,
            "recipient" : recipient,
            "ts_ms"     : ts_ms,
            "client_sig": sig_b64,
            "srv_sig"   : srv_sig,
            "sig_valid" : sig_valid,
        })

    # Forward to recipient
    fwd = json.dumps({
        "type"      : "INCOMING_MSG",
        "msg_id"    : msg_id,
        "ts_ms"     : ts_ms,
        "sender"    : sender,
        "ciphertext": ct_b64,
        "sig"       : sig_b64,
        "srv_sig"   : srv_sig,
    }).encode()

    with lock:
        r_session = next(
            (s for s in sessions.values()
             if s["username"] == recipient and time.time() < s["expires"]),
            None)

    if r_session:
        sock.sendto(fwd, r_session["addr"])
    else:
        offline_queue.setdefault(recipient, []).append(fwd)

    # ACK to sender
    ok(sock, addr, msg_id=msg_id, delivered=bool(r_session))


def handle_group_create(sock, addr, pkt):
    token   = pkt.get("token", "")
    session = get_session(token)
    if not session:
        return err(sock, addr, "not authenticated")
    gname = pkt.get("group_name", "").strip()
    gid   = base64.b64encode(os.urandom(8)).decode().rstrip("=")
    with lock:
        groups[gid] = {"name": gname, "members": {session["username"]}}
    print(f"[GROUP] {session['username']} created group {gname} ({gid})")
    ok(sock, addr, group_id=gid, msg=f"group '{gname}' created")


def handle_group_join(sock, addr, pkt):
    token   = pkt.get("token", "")
    session = get_session(token)
    if not session:
        return err(sock, addr, "not authenticated")
    gid = pkt.get("group_id", "")
    with lock:
        if gid not in groups:
            return err(sock, addr, "unknown group")
        groups[gid]["members"].add(session["username"])
    ok(sock, addr, msg="joined")


def handle_group_leave(sock, addr, pkt):
    token   = pkt.get("token", "")
    session = get_session(token)
    if not session:
        return err(sock, addr, "not authenticated")
    gid = pkt.get("group_id", "")
    with lock:
        if gid not in groups:
            return err(sock, addr, "unknown group")
        groups[gid]["members"].discard(session["username"])
    ok(sock, addr, msg="left group")


def handle_group_msg(sock, addr, pkt):
    """
    Group message: server re-encrypts (or relays) the ciphertext to each member.
    For simplicity: the sender encrypts with a group key (distributed at join).
    Server relays the same ciphertext blob to all online members.
    """
    token   = pkt.get("token", "")
    session = get_session(token)
    if not session:
        return err(sock, addr, "not authenticated")

    sender = session["username"]
    gid    = pkt.get("group_id", "")
    msg_id = pkt.get("msg_id", "")
    ts_ms  = pkt.get("ts_ms", 0)
    ct_b64 = pkt.get("ciphertext", "")
    sig_b64= pkt.get("sig", "")

    if not check_replay(msg_id, ts_ms):
        return err(sock, addr, "replay detected")

    with lock:
        if gid not in groups:
            return err(sock, addr, "unknown group")
        members = set(groups[gid]["members"])

    fwd = json.dumps({
        "type"      : "INCOMING_GROUP_MSG",
        "msg_id"    : msg_id,
        "ts_ms"     : ts_ms,
        "sender"    : sender,
        "group_id"  : gid,
        "ciphertext": ct_b64,
        "sig"       : sig_b64,
    }).encode()

    delivered = 0
    for member in members:
        if member == sender:
            continue
        with lock:
            m_session = next(
                (s for s in sessions.values()
                 if s["username"] == member and time.time() < s["expires"]),
                None)
        if m_session:
            sock.sendto(fwd, m_session["addr"])
            delivered += 1
        else:
            offline_queue.setdefault(member, []).append(fwd)

    ok(sock, addr, msg_id=msg_id, delivered=delivered,
       total=len(members) - 1)


def handle_get_pubkey(sock, addr, pkt):
    """Return a user's Ed25519 public key so another user can verify signatures."""
    token = pkt.get("token", "")
    if not get_session(token):
        return err(sock, addr, "not authenticated")
    target = pkt.get("username", "")
    with lock:
        u = users.get(target)
    if not u or not u.get("ed_pub_bytes"):
        return err(sock, addr, "no key found")
    ok(sock, addr, username=target,
       ed_pub=b64e(u["ed_pub_bytes"]))


def handle_nr_log(sock, addr, pkt):
    """Return non-repudiation log entries for a message id."""
    token = pkt.get("token", "")
    if not get_session(token):
        return err(sock, addr, "not authenticated")
    msg_id = pkt.get("msg_id", "")
    entries = [e for e in nr_log if e["msg_id"] == msg_id]
    ok(sock, addr, entries=entries, srv_ed_pub=SRV_ED_PUB_B64)


# ─────────────────────────────────────────────────────────────────────────────
# Dispatch table
# ─────────────────────────────────────────────────────────────────────────────

HANDLERS = {
    "REGISTER"        : handle_register,
    "LOGIN_CHALLENGE" : handle_login_challenge,
    "LOGIN_RESPONSE"  : handle_login_response,
    "KEY_UPLOAD"      : handle_key_upload,
    "MSG"             : handle_msg,
    "GROUP_CREATE"    : handle_group_create,
    "GROUP_JOIN"      : handle_group_join,
    "GROUP_LEAVE"     : handle_group_leave,
    "GROUP_MSG"       : handle_group_msg,
    "GET_PUBKEY"      : handle_get_pubkey,
    "NR_LOG"          : handle_nr_log,
}


# ─────────────────────────────────────────────────────────────────────────────
# Main loop
# ─────────────────────────────────────────────────────────────────────────────

def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
    print(f"SecureChat server listening on {HOST}:{PORT}")
    print(f"Server Ed25519 pub: {SRV_ED_PUB_B64[:32]}…")

    while True:
        try:
            raw, addr = sock.recvfrom(65535)
            pkt = json.loads(raw.decode())
            t   = pkt.get("type", "")
            h   = HANDLERS.get(t)
            if h:
                threading.Thread(target=h, args=(sock, addr, pkt),
                                 daemon=True).start()
            else:
                err(sock, addr, f"unknown type: {t}")
        except json.JSONDecodeError:
            pass
        except Exception as e:
            print(f"[ERR] {e}")


if __name__ == "__main__":
    main()
