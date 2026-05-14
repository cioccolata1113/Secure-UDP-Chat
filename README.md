# HW3 – Secure UDP Chat Application

## Team
_(write your names here)_

---

## Dependencies

Python 3.11+ required.

```bash
pip install -r requirements.txt
```

`requirements.txt` contains:
```
cryptography>=41.0.0
```

---

## How to Run

### 1. Start the server
```bash
python server.py
```
The server listens on `127.0.0.1:9999`.

### 2. Start the client (interactive mode)
```bash
python client.py
```

Available interactive commands:
```
> register            # prompts for username + password
> login               # prompts for username + password
> chat <message>      # send an encrypted chat message
> logout              # explicitly log out
> quit                # logout (if logged in) and exit
```

### 3. One-shot CLI
```bash
python client.py register
python client.py login
python client.py interactive
```

---

## How to Create a User

Start the client and run:
```
> register
  Username: alice
  Password: <hidden input>
```

The server will validate the password against the policy (see below).  
On success: `[+] Registered successfully`  
On failure: a human-readable rejection message is printed.

---

## Password Policy

Passwords must satisfy **all** of the following:

| Rule | Requirement |
|------|-------------|
| Length | 10–128 characters |
| Uppercase | At least 1 uppercase letter (A–Z) |
| Lowercase | At least 1 lowercase letter (a–z) |
| Digit | At least 1 digit (0–9) |
| Special character | At least 1 of: `!@#$%^&*()-_=+[]{}|;:'",.<>?/\`` |
| Not common | Not in a blocklist of trivially-guessable passwords |

Examples of **rejected** passwords:
- `hello` – too short, no uppercase, no digit, no special char
- `HelloWorld` – no digit, no special char
- `Password1!` – in common-password blocklist

Examples of **accepted** passwords:
- `Str0ng!Passw0rd`
- `Tr0ub4dor&3`
- `C0rrect-H0rse!Battery`

---

## How to Log In

```
> login
  Username: alice
  Password: <hidden input>
[+] Logged in as alice.
    Session expires after 300s inactivity or 3600s absolute.
```

On success you receive a **session token** and a **session AES key**.  
All subsequent `chat` messages are authenticated with these.

---

## How Logout Works

```
> logout
[+] alice logged out
```

The client sends a `LOGOUT` message to the server containing the session token.  
The server immediately **invalidates** the token.  
Any subsequent message using the old token will receive `SESSION_EXPIRED`.

---

## How to Test Session Expiration

**Quick test (requires server restart):**

1. Edit `server.py`, change `SESSION_TIMEOUT = 300` → `SESSION_TIMEOUT = 5`
2. Restart the server: `python server.py`
3. Log in normally.
4. Wait 6+ seconds without sending any chat.
5. Send a chat message: expect `[!] Session expired`

**Testing absolute max-age:**

1. Edit `server.py`, change `MAX_SESSION_AGE = 3600` → `MAX_SESSION_AGE = 5`
2. Restart the server.
3. Log in normally.
4. Keep sending chat every second (to keep inactivity timer reset).
5. After ~5 seconds, the session will be rejected by the absolute-age check.

---

## How to Test Protection Against Repeated Failed Login Attempts

**Automated test:**
```bash
python test_hw3.py
```

**Manual test:**
1. Register a user: `> register` → username `testuser`, valid password.
2. Attempt login 5 times with the **wrong** password.
3. On the 5th+ attempt, the server responds:
   ```
   [-] Login failed: Account locked. Try again in 60s.
   ```
4. Even with the **correct** password, login is rejected during lockout.
5. Wait 60 seconds → lockout lifts → login with correct password succeeds.

---

## Running the Full Test Suite

```bash
# Terminal 1
python server.py

# Terminal 2
python test_hw3.py
```

Test coverage:
- Password policy enforcement (6 cases)
- Account lockout after 5 failed attempts
- Logout invalidates session
- Post-logout messages are rejected
