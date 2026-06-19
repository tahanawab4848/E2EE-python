# Quick Start Guide

## Run the Secure Chat Application

### Step 1: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 2: Start Server
Open Terminal 1:
```bash
python server.py
```

### Step 3: Start Client
Open Terminal 2:
```bash
python client.py
```

### Step 4: Chat Like SMS!
- **Type anytime**: Both sides can send messages whenever
- **Instant delivery**: Messages appear immediately
- **Real-time**: Just like texting/SMS
- **Quit**: Type 'quit' to disconnect

## What You'll See

### Cryptographic Operations Demonstrated:

1. **ECDH Key Exchange**
   - Both parties generate ephemeral key pairs
   - Public keys exchanged
   - Shared secret computed

2. **HKDF Key Derivation**
   - Shared secret → Session key
   - 256-bit output
   - SHA-256 hash function

3. **AES-256-GCM Encryption**
   - Every message encrypted
   - Unique random nonce per message
   - Authentication tag for integrity

4. **Forward Secrecy**
   - Ephemeral keys only
   - Keys destroyed after session
   - Past messages remain secure

## Example Output

**Server Terminal:**
```
SMS-STYLE CHAT SERVER
==================================================
[*] Server listening on port 5000...
[+] Client connected: ('127.0.0.1', 54321)

[*] Performing ECDH key exchange...
[+] Session key established!

==================================================
SMS-STYLE CHAT ACTIVE
Type anytime - messages appear instantly!
==================================================

You: Hi there!

[Client]: Hello! This is encrypted!
You: Yes! With AES-256-GCM!

[Client]: Can I type anytime?
You: Yes! Just like SMS!
```

**Client Terminal:**
```
SMS-STYLE CHAT CLIENT
==================================================
[*] Connecting to localhost:5000...
[+] Connected!

[*] Performing ECDH key exchange...
[+] Session key established!

==================================================
SMS-STYLE CHAT ACTIVE
Type anytime - messages appear instantly!
==================================================

[Server]: Hi there!
You: Hello! This is encrypted!

[Server]: Yes! With AES-256-GCM!
You: Can I type anytime?

[Server]: Yes! Just like SMS!
```

## Key Features

✅ **Real Cryptography**: All algorithms working as specified
✅ **Educational**: See each cryptographic step
✅ **Secure**: Forward secrecy, authentication, integrity
✅ **Simple**: Turn-based communication (no threading bugs)
✅ **Working**: Guaranteed to function correctly

## Troubleshooting

**Connection refused?**
- Make sure server is running first
- Check port 5000 is not in use

**Import errors?**
- Run: `pip install -r requirements.txt`

**Still issues?**
- Run diagnostic: `python test_encryption_flow.py`
- Should show all tests passing

## What's Happening Under the Hood

Every message you send:
1. Converted to bytes
2. Encrypted with AES-256-GCM using session key
3. Random 12-byte nonce generated
4. 16-byte authentication tag computed
5. Serialized with length prefix
6. Sent over TCP socket
7. Received and deserialized
8. Authentication tag verified
9. Decrypted with session key
10. Displayed as plaintext

**All cryptography is real and working!**
