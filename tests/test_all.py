#!/usr/bin/env python3
"""
tests/test_all.py – Integration tests for SecureChat
Starts the server in a background thread and runs all test scenarios.
"""

import sys, os, time, threading, json
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import server.server as srv_mod
from client.client_lib import SecureChatClient

# ── Patch server to use a random port ────────────────────────────────────────
import socket as _sock
TEST_PORT = 19999

def start_server():
    import importlib
    srv_mod.HOST = "127.0.0.1"
    srv_mod.PORT = TEST_PORT
    t = threading.Thread(target=srv_mod.main, daemon=True)
    t.start()
    time.sleep(0.3)
    return t


def make_client():
    return SecureChatClient("127.0.0.1", TEST_PORT)


PASS = "[OK]"
FAIL = "[FAIL]"

results = []

def test(name, expr):
    if expr:
        print(f"  {PASS} {name}")
        results.append((name, True))
    else:
        print(f"  {FAIL} {name}  <- FAILED")
        results.append((name, False))


# ─────────────────────────────────────────────────────────────────────────────

def run_tests():
    print("\n" + "="*60)
    print("SecureChat Integration Tests")
    print("="*60)

    # ── 1. Registration ───────────────────────────────────────────────────────
    print("\n[1] Registration")
    c = make_client()
    r = c.register("alice", "Str0ng!Passw0rd")
    test("alice registers", r.get("status") == "ok")
    r = c.register("bob", "An0ther!Passw0rd")
    test("bob registers", r.get("status") == "ok")
    r = c.register("alice", "whatever")
    test("duplicate username rejected", r.get("status") == "error")

    # ── 2. Authentication ─────────────────────────────────────────────────────
    print("\n[2] Authentication")
    alice = make_client()
    r = alice.login("alice", "Str0ng!Passw0rd")
    test("alice login OK", r.get("status") == "ok")
    test("alice got token", bool(alice.token))

    bad = make_client()
    r = bad.login("alice", "wrong_password")
    test("wrong password rejected", r.get("status") == "error")

    # ── 3. 1-to-1 messaging ───────────────────────────────────────────────────
    print("\n[3] 1-to-1 Messaging")
    bob = make_client()
    bob.login("bob", "An0ther!Passw0rd")

    # Fetch each other's Ed25519 keys first
    alice.get_peer_pubkey("bob")
    bob.get_peer_pubkey("alice")

    r = alice.send_message("bob", "Hello Bob!")
    test("alice sends to bob (delivered)", r.get("delivered") == True)

    time.sleep(0.4)
    msg = bob.inbox.get_nowait() if not bob.inbox.empty() else None
    test("bob receives message",  msg is not None)
    if msg:
        test("plaintext correct",  msg["text"] == "Hello Bob!")
        test("sender is alice",    msg["sender"] == "alice")

    # ── 4. Non-repudiation / signature verification ───────────────────────────
    print("\n[4] Non-repudiation")
    r2 = alice.send_message("bob", "Signed message")
    time.sleep(0.4)
    msg2 = bob.inbox.get_nowait() if not bob.inbox.empty() else None
    test("signed message received",  msg2 is not None)
    if msg2:
        test("signature verified", msg2.get("verified") == True)

    # NR log from server
    nr = alice.get_nr_log(r2["msg_id"])
    test("NR log has entry",
         bool(nr.get("entries")) and len(nr["entries"]) > 0)

    # ── 5. Replay protection ──────────────────────────────────────────────────
    print("\n[5] Replay Protection")
    # Manually replay the last packet
    import copy
    old_pkt = {
        "type"      : "MSG",
        "token"     : alice.token,
        "msg_id"    : r2["msg_id"],          # same msg_id
        "ts_ms"     : r2["msg_id"] and 1000, # old ts
        "recipient" : "bob",
        "ciphertext": "fake",
        "sig"       : "",
    }
    alice._send_raw(old_pkt)
    time.sleep(0.3)
    # inbox should NOT have a new message with that id
    replayed = False
    while not bob.inbox.empty():
        m = bob.inbox.get_nowait()
        if m.get("msg_id") == r2["msg_id"]:
            replayed = True
    test("replay rejected (not delivered again)", not replayed)

    # ── 6. Duplicate detection (client-side) ──────────────────────────────────
    print("\n[6] Duplicate Detection")
    from shared.crypto import new_msg_id, now_ms, aes_gcm_encrypt, b64e, sign, ed25519_pub_to_bytes
    mid   = new_msg_id()
    ts    = now_ms()
    key   = bob._peer_key("alice")
    ct    = aes_gcm_encrypt(key, b"dup test")
    ct_b64= b64e(ct)
    fwd   = json.dumps({
        "type"      : "INCOMING_MSG",
        "msg_id"    : mid,
        "ts_ms"     : ts,
        "sender"    : "alice",
        "ciphertext": ct_b64,
        "sig"       : "",
        "srv_sig"   : "",
    }).encode()
    bob.sock.sendto(fwd, ("127.0.0.1", TEST_PORT - 1))  # spoof direction
    # Send same fwd twice via helper
    bob._handle_incoming(json.loads(fwd))
    bob._handle_incoming(json.loads(fwd))  # second time
    time.sleep(0.2)
    count = 0
    while not bob.inbox.empty():
        m = bob.inbox.get_nowait()
        if m.get("msg_id") == mid:
            count += 1
    test("duplicate shown only once", count == 1)

    # ── 7. Group chat ─────────────────────────────────────────────────────────
    print("\n[7] Group Chat")
    charlie = make_client()
    charlie.register("charlie", "Ch4rlie!Passw0rd")
    charlie.login("charlie", "Ch4rlie!Passw0rd")
    time.sleep(0.6)   # let charlie's KEY_UPLOAD ACK be consumed
    # Drain any stale responses from alice/bob queues
    _drain_q(alice._resp_q)
    _drain_q(bob._resp_q)

    r = alice.create_group("TestGroup")
    test("group created", r.get("status") == "ok")
    gid = r.get("group_id", "")

    r = bob.join_group(gid)
    test("bob joins group", r.get("status") == "ok")
    r = charlie.join_group(gid)
    test("charlie joins group", r.get("status") == "ok")

    r = alice.send_group_message(gid, "Hello group!")
    test("group message sent", r.get("delivered") is not None)
    time.sleep(0.5)
    bob_got     = any(m.get("text") == "Hello group!" for m in _drain(bob.inbox))
    charlie_got = any(m.get("text") == "Hello group!" for m in _drain(charlie.inbox))
    test("bob received group msg",     bob_got)
    test("charlie received group msg", charlie_got)

    # Leave group
    r = bob.leave_group(gid)
    test("bob leaves group", r.get("status") == "ok")

    # ── 8. Offline delivery ───────────────────────────────────────────────────
    print("\n[8] Offline Message Delivery")
    dave = make_client()
    dave.register("dave", "D4ve!Passw0rd") # register but don't login
    
    # alice sends to dave who is NOT logged in
    r = alice.send_message("dave", "You were offline")
    test("msg accepted for offline user", r is not None)
    
    # now dave logs in
    dave.login("dave", "D4ve!Passw0rd")
    time.sleep(1.0)
    dave_got = any(m.get("text") == "You were offline"
                   for m in _drain(dave.inbox))
    test("dave gets offline message on login", dave_got)

    # ── Summary ───────────────────────────────────────────────────────────────
    print("\n" + "="*60)
    passed = sum(1 for _, v in results if v)
    total  = len(results)
    print(f"Results: {passed}/{total} tests passed")
    print("="*60)

    for c in [alice, bob, charlie, dave, bad]:
        try: c.close()
        except: pass


def _drain(q):
    items = []
    while not q.empty():
        try: items.append(q.get_nowait())
        except: break
    return items

def _drain_q(q):
    while not q.empty():
        try: q.get_nowait()
        except: break


if __name__ == "__main__":
    # Ensure clean slate before starting server
    if os.path.exists("data/users.json"):
        os.remove("data/users.json")
    # Also clear the in-memory dictionary since 'import srv_mod' 
    # might have loaded it before we deleted the file.
    srv_mod.users.clear()

    start_server()
    run_tests()
