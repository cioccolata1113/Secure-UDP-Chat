#!/usr/bin/env python3
"""
client/chat_cli.py – SecureChat interactive terminal client
Usage:
  python3 client/chat_cli.py [server_host] [server_port]
"""

import sys, os, threading, queue, time
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from client.client_lib import SecureChatClient

HELP = """
Commands
--------
  /register <user> <pass>      – create account
  /login    <user> <pass>      – log in
  /msg      <user> <text…>     – send 1-to-1 message
  /group    create <name>      – create a group (returns group_id)
  /group    join   <gid>       – join a group
  /group    leave  <gid>       – leave a group
  /gmsg     <gid>  <text…>     – send group message
  /fetchkey <user>             – fetch peer Ed25519 pub key (enables sig verification)
  /nrlog    <msg_id>           – query non-repudiation log for a message
  /help                        – show this help
  /quit                        – exit
"""

def print_inbox(client: SecureChatClient):
    while True:
        try:
            # Block until at least one message is available
            first_msg = client.inbox.get(timeout=0.3)
            msgs = [first_msg]
        except queue.Empty:
            continue
        
        # Drain the rest of the inbox that arrived simultaneously
        while not client.inbox.empty():
            try:
                msgs.append(client.inbox.get_nowait())
            except queue.Empty:
                break
        
        # Sort messages by timestamp (ts_ms) to handle UDP reordering
        msgs.sort(key=lambda m: m.get("ts_ms", 0))

        for msg in msgs:
            if msg["type"] == "MSG":
                ts   = time.strftime("%H:%M:%S", time.localtime(msg["ts_ms"] / 1000))
                vfy  = "✓ signed" if msg.get("verified") else "? unverified"
                print(f"\n  [{ts}] {msg['sender']} → you  ({vfy})")
                print(f"  {msg['text']}")
            elif msg["type"] == "GROUP_MSG":
                ts   = time.strftime("%H:%M:%S", time.localtime(msg["ts_ms"] / 1000))
                print(f"\n  [{ts}] {msg['sender']} → group:{msg['group_id']}")
                print(f"  {msg['text']}")
        print("  > ", end="", flush=True)


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 9999

    client = SecureChatClient(host, port)
    print(f"SecureChat CLI  –  server {host}:{port}")
    print("Type /help for commands.\n")

    # Background thread to print incoming messages
    t = threading.Thread(target=print_inbox, args=(client,), daemon=True)
    t.start()

    while True:
        try:
            line = input("  > ").strip()
        except (EOFError, KeyboardInterrupt):
            break

        if not line:
            continue
        parts = line.split(None, 2)
        cmd   = parts[0].lower()

        if cmd == "/help":
            print(HELP)

        elif cmd == "/register":
            if len(parts) < 3:
                print("  Usage: /register <user> <pass>"); continue
            r = client.register(parts[1], parts[2])
            print(f"  {r}")

        elif cmd == "/login":
            if len(parts) < 3:
                print("  Usage: /login <user> <pass>"); continue
            r = client.login(parts[1], parts[2])
            print(f"  {r}")
            if r and r.get("status") == "ok":
                print(f"  Logged in as {parts[1]}")

        elif cmd == "/msg":
            if not client.token:
                print("  Not logged in"); continue
            if len(parts) < 3:
                print("  Usage: /msg <user> <text>"); continue
            recip, text = parts[1], parts[2]
            r = client.send_message(recip, text)
            status = "delivered ✓" if r.get("delivered") else "pending/failed ✗"
            print(f"  [{r['msg_id'][:8]}…] {status}")

        elif cmd == "/group":
            if not client.token:
                print("  Not logged in"); continue
            sub = parts[1] if len(parts) > 1 else ""
            if sub == "create":
                name = parts[2] if len(parts) > 2 else "unnamed"
                r    = client.create_group(name)
                print(f"  {r}")
            elif sub == "join":
                gid = parts[2] if len(parts) > 2 else ""
                r   = client.join_group(gid)
                print(f"  {r}")
            elif sub == "leave":
                gid = parts[2] if len(parts) > 2 else ""
                r   = client.leave_group(gid)
                print(f"  {r}")
            else:
                print("  /group create|join|leave <name|gid>")

        elif cmd == "/gmsg":
            if not client.token:
                print("  Not logged in"); continue
            if len(parts) < 3:
                print("  Usage: /gmsg <gid> <text>"); continue
            gid, text = parts[1], parts[2]
            r = client.send_group_message(gid, text)
            status = "delivered ✓" if r.get("delivered") else "pending/failed ✗"
            print(f"  [{r.get('msg_id','?')[:8]}…] {status}")

        elif cmd == "/fetchkey":
            if not client.token:
                print("  Not logged in"); continue
            user = parts[1] if len(parts) > 1 else ""
            ok   = client.get_peer_pubkey(user)
            print(f"  Key for {user}: {'fetched ✓' if ok else 'not found ✗'}")

        elif cmd == "/nrlog":
            if not client.token:
                print("  Not logged in"); continue
            mid = parts[1] if len(parts) > 1 else ""
            r   = client.get_nr_log(mid)
            import json
            print(json.dumps(r, indent=2))

        elif cmd == "/quit":
            break

        else:
            print(f"  Unknown command: {cmd}  (type /help)")

    client.close()
    print("Bye.")


if __name__ == "__main__":
    main()
