#!/usr/bin/env python3
"""
client/client_lib.py – SecureChat client library (v2)
======================================================
Response routing fix: background thread routes server responses into either:
  - _ack_evts  (keyed by msg_id) for reliable-send ACKs
  - _resp_q    for synchronous command responses
  - inbox      for INCOMING_MSG / INCOMING_GROUP_MSG
"""

import socket, json, os, sys, time, threading, hmac as _hmac, hashlib, base64, queue
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from shared.crypto import (
    hash_password, aes_gcm_encrypt, aes_gcm_decrypt,
    gen_ed25519_keypair, ed25519_pub_to_bytes,
    ed25519_pub_from_bytes, sign, verify_sig,
    b64e, b64d, new_msg_id, now_ms
)

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 9999
RECV_TIMEOUT = 0.3
ACK_TIMEOUT  = 2.0
MAX_RETRIES  = 4
RECV_BUF     = 65535


class SecureChatClient:
    def __init__(self, server_host=SERVER_HOST, server_port=SERVER_PORT):
        self.srv_addr  = (server_host, server_port)
        self.sock      = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(RECV_TIMEOUT)

        self.username  = None
        self.token     = None

        # Ed25519 key for non-repudiation
        self.ed_priv, self.ed_pub = gen_ed25519_keypair()

        self.group_keys: dict       = {}
        self.peer_ed_pub: dict      = {}
        self.seen_ids: set          = set()

        self.inbox     = queue.Queue()
        self._resp_q   = queue.Queue()
        self._ack_evts = {}

        self._running  = True
        threading.Thread(target=self._recv_loop, daemon=True).start()

    def _send_raw(self, obj: dict):
        self.sock.sendto(json.dumps(obj).encode(), self.srv_addr)

    def _recv_loop(self):
        while self._running:
            try:
                raw, _ = self.sock.recvfrom(RECV_BUF)
                pkt    = json.loads(raw.decode())
            except (socket.timeout, json.JSONDecodeError, OSError):
                continue

            t = pkt.get("type", "")
            if t in ("INCOMING_MSG", "INCOMING_GROUP_MSG"):
                self._handle_incoming(pkt)
            elif pkt.get("status") == "ok" and "msg_id" in pkt and pkt["msg_id"] in self._ack_evts:
                self._ack_evts[pkt["msg_id"]].set()
            else:
                self._resp_q.put(pkt)

    def _recv_response(self, timeout=5.0):
        try:
            return self._resp_q.get(timeout=timeout)
        except queue.Empty:
            return None

    def _reliable_send(self, obj: dict, msg_id: str) -> bool:
        ev = threading.Event()
        self._ack_evts[msg_id] = ev
        try:
            for _ in range(MAX_RETRIES):
                self._send_raw(obj)
                if ev.wait(timeout=ACK_TIMEOUT):
                    return True
            return False
        finally:
            self._ack_evts.pop(msg_id, None)

    def _handle_incoming(self, pkt: dict):
        mid = pkt.get("msg_id", "")
        if mid in self.seen_ids:
            return
        self.seen_ids.add(mid)
        if pkt["type"] == "INCOMING_MSG":
            self._decrypt_and_queue(pkt)
        else:
            self._decrypt_group_and_queue(pkt)

    def _decrypt_and_queue(self, pkt: dict):
        sender = pkt.get("sender", "")
        ct_b64 = pkt.get("ciphertext", "")
        key    = self._peer_key(sender)
        try:
            text = aes_gcm_decrypt(key, b64d(ct_b64)).decode(errors="replace")
        except Exception:
            text = "[decryption failed]"

        sig_b64  = pkt.get("sig", "")
        verified = False
        if sig_b64 and sender in self.peer_ed_pub:
            data = (f"{pkt['msg_id']}|{pkt['ts_ms']}|"
                    f"{sender}|{self.username}|{ct_b64}").encode()
            try:
                verified = verify_sig(self.peer_ed_pub[sender], b64d(sig_b64), data)
            except Exception:
                pass

        self.inbox.put({
            "type": "MSG", "sender": sender,
            "msg_id": pkt["msg_id"], "ts_ms": pkt["ts_ms"],
            "text": text, "verified": verified,
        })

    def _decrypt_group_and_queue(self, pkt: dict):
        gid    = pkt.get("group_id", "")
        key    = self.group_keys.get(gid)
        ct_b64 = pkt.get("ciphertext", "")
        try:
            text = aes_gcm_decrypt(key, b64d(ct_b64)).decode(errors="replace") if key else "[no group key]"
        except Exception:
            text = "[decryption failed]"
        self.inbox.put({
            "type": "GROUP_MSG", "sender": pkt.get("sender"),
            "group_id": gid, "msg_id": pkt["msg_id"],
            "ts_ms": pkt["ts_ms"], "text": text,
        })

    def _peer_key(self, peer: str) -> bytes:
        pair = tuple(sorted([self.username or "", peer]))
        return hashlib.sha256(
            f"SecureChat-v1|{pair[0]}|{pair[1]}|demo-shared-key".encode()
        ).digest()

    def _group_key(self, gid: str) -> bytes:
        return hashlib.sha256(
            f"SecureChat-group|{gid}|demo-group-secret".encode()
        ).digest()

    def _sign_msg(self, msg_id, ts_ms, recipient, ct_b64) -> str:
        data = f"{msg_id}|{ts_ms}|{self.username}|{recipient}|{ct_b64}".encode()
        return b64e(sign(self.ed_priv, data))

    # ── Public API ────────────────────────────────────────────────────────────

    def register(self, username: str, password: str) -> dict:
        self._send_raw({"type": "REGISTER", "username": username,
                        "password": password})
        return self._recv_response() or {"status": "error", "msg": "timeout"}

    def login(self, username: str, password: str) -> dict:
        self._send_raw({"type": "LOGIN_CHALLENGE", "username": username})
        r1 = self._recv_response()
        if not r1 or r1.get("status") != "ok":
            return r1 or {"status": "error", "msg": "timeout"}

        nonce      = r1["nonce"]
        salt       = b64d(r1["salt"])
        pw_hash, _ = hash_password(password, salt=salt)
        response   = _hmac.new(pw_hash, nonce.encode(), "sha256").hexdigest()

        self._send_raw({"type": "LOGIN_RESPONSE", "username": username,
                        "response": response})
        r2 = self._recv_response()
        if r2 and r2.get("status") == "ok":
            self.username = username
            self.token    = r2["token"]
            # Upload Ed25519 pub key (non-repudiation)
            self._send_raw({"type": "KEY_UPLOAD", "token": self.token,
                            "ed_pub": b64e(ed25519_pub_to_bytes(self.ed_pub))})
            self._recv_response(timeout=2)  # consume ACK
        return r2 or {"status": "error", "msg": "timeout"}

    def send_message(self, recipient: str, text: str) -> dict:
        assert self.username and self.token, "not logged in"
        key    = self._peer_key(recipient)
        ct_b64 = b64e(aes_gcm_encrypt(key, text.encode()))
        mid    = new_msg_id()
        ts     = now_ms()
        sig    = self._sign_msg(mid, ts, recipient, ct_b64)
        pkt    = {"type": "MSG", "token": self.token,
                  "msg_id": mid, "ts_ms": ts,
                  "recipient": recipient, "ciphertext": ct_b64, "sig": sig}
        ok = self._reliable_send(pkt, mid)
        return {"delivered": ok, "msg_id": mid}

    def create_group(self, group_name: str) -> dict:
        self._send_raw({"type": "GROUP_CREATE", "token": self.token,
                        "group_name": group_name})
        r = self._recv_response()
        if r and r.get("status") == "ok":
            gid = r["group_id"]
            self.group_keys[gid] = self._group_key(gid)
        return r or {"status": "error", "msg": "timeout"}

    def join_group(self, gid: str) -> dict:
        self._send_raw({"type": "GROUP_JOIN", "token": self.token,
                        "group_id": gid})
        r = self._recv_response()
        if r and r.get("status") == "ok":
            self.group_keys[gid] = self._group_key(gid)
        return r or {"status": "error", "msg": "timeout"}

    def leave_group(self, gid: str) -> dict:
        self._send_raw({"type": "GROUP_LEAVE", "token": self.token,
                        "group_id": gid})
        self.group_keys.pop(gid, None)
        return self._recv_response() or {"status": "error", "msg": "timeout"}

    def send_group_message(self, gid: str, text: str) -> dict:
        key = self.group_keys.get(gid)
        if not key:
            return {"status": "error", "msg": "not in group / no key"}
        ct_b64 = b64e(aes_gcm_encrypt(key, text.encode()))
        mid    = new_msg_id()
        ts     = now_ms()
        data   = f"{mid}|{ts}|{self.username}|{gid}|{ct_b64}".encode()
        sig    = b64e(sign(self.ed_priv, data))
        pkt    = {"type": "GROUP_MSG", "token": self.token,
                  "msg_id": mid, "ts_ms": ts,
                  "group_id": gid, "ciphertext": ct_b64, "sig": sig}
        ok = self._reliable_send(pkt, mid)
        return {"delivered": ok, "msg_id": mid}

    def get_peer_pubkey(self, username: str) -> bool:
        self._send_raw({"type": "GET_PUBKEY", "token": self.token,
                        "username": username})
        r = self._recv_response()
        if r and r.get("status") == "ok":
            self.peer_ed_pub[username] = ed25519_pub_from_bytes(b64d(r["ed_pub"]))
            return True
        return False

    def get_nr_log(self, msg_id: str) -> dict:
        self._send_raw({"type": "NR_LOG", "token": self.token,
                        "msg_id": msg_id})
        return self._recv_response() or {}

    def close(self):
        self._running = False
        try:
            self.sock.close()
        except Exception:
            pass
