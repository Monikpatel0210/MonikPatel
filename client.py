"""
Client for the simple E2EE chat.

- On first run for a username, it generates RSA keys and saves them:
  <username>_private.pem, <username>_public.pem
- Registers public key with server on connect.
- Commands:
    start_session <target>   -> request target pubkey, create AES-256 key, encrypt with target pubkey and send
    send <target> <message>  -> AES-GCM encrypt message with session key and send
    exit                     -> quit

Client keeps <username>_messages.json logging ciphertext and plaintext.
"""

import socket
import threading
import json
import base64
import os
from datetime import datetime
from typing import Dict

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import secrets

HOST = '127.0.0.1'
PORT = 9000
BUFFER = 65536


def save_messages(username: str, entry: dict):
    fname = f"{username}_messages.json"
    try:
        try:
            with open(fname, 'r', encoding='utf-8') as f:
                logs = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            logs = []
        logs.append(entry)
        with open(fname, 'w', encoding='utf-8') as f:
            json.dump(logs, f, indent=2)
    except Exception as e:
        print('[client] Failed to write messages file:', e)


def generate_rsa(username: str):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub = priv.public_key()
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(f"{username}_private.pem", 'wb') as f:
        f.write(priv_pem)
    with open(f"{username}_public.pem", 'wb') as f:
        f.write(pub_pem)
    return priv, pub


def load_keys(username: str):
    priv = None
    pub = None
    try:
        with open(f"{username}_private.pem", 'rb') as f:
            priv = serialization.load_pem_private_key(f.read(), password=None)
        with open(f"{username}_public.pem", 'rb') as f:
            pub = serialization.load_pem_public_key(f.read())
    except FileNotFoundError:
        priv, pub = generate_rsa(username)
    return priv, pub


def send_json(sock: socket.socket, obj: dict):
    data = (json.dumps(obj, separators=(",", ":")) + "\n").encode('utf-8')
    sock.sendall(data)


def aes_encrypt_b64(aes_key: bytes, plaintext: str) -> str:
    aesgcm = AESGCM(aes_key)
    nonce = secrets.token_bytes(12)
    ct = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
    return base64.b64encode(nonce + ct).decode('utf-8')


def aes_decrypt_b64(aes_key: bytes, payload_b64: str):
    try:
        raw = base64.b64decode(payload_b64)
        nonce = raw[:12]
        ct = raw[12:]
        aesgcm = AESGCM(aes_key)
        pt = aesgcm.decrypt(nonce, ct, None)
        return pt.decode('utf-8')
    except Exception:
        return None


def rsa_encrypt_pub_pem(pub_pem_str: str, data: bytes) -> str:
    pub = serialization.load_pem_public_key(pub_pem_str.encode('utf-8'))
    enc = pub.encrypt(
        data,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return base64.b64encode(enc).decode('utf-8')


def rsa_decrypt_priv(priv, b64data: str) -> bytes:
    enc = base64.b64decode(b64data)
    dec = priv.decrypt(
        enc,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    return dec


def listen_loop(sock: socket.socket, username: str, priv, session_keys: Dict[str, bytes]):
    buffer = b""
    try:
        while True:
            chunk = sock.recv(BUFFER)
            if not chunk:
                print('[client] server closed connection')
                break
            buffer += chunk
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                if not line:
                    continue
                try:
                    msg = json.loads(line.decode('utf-8'))
                except Exception as e:
                    print('[client] invalid json:', e)
                    continue
                mtype = msg.get('type')
                if mtype == 'pub_response':
                    target = msg.get('target')
                    pub = msg.get('public_key')
                    if pub:
                        with open(f"{target}_public_from_server.pem", 'wb') as f:
                            f.write(pub.encode('utf-8'))
                elif mtype == 'session_key':
                    frm = msg.get('from')
                    payload = msg.get('payload')
                    print(f"\n[CIPHERTEXT - session_key] from {frm}: {payload}")
                    try:
                        dec = rsa_decrypt_priv(priv, payload)
                        session_keys[frm] = dec
                        print(f"[DECRYPTED - session_key] from {frm}: (stored session key len={len(dec)})")
                        entry = {"timestamp": datetime.utcnow().isoformat() + "Z", "type": "session_key_received", "from": frm, "to": username, "ciphertext": payload, "plaintext": "<session key stored>"}
                        save_messages(username, entry)
                    except Exception as e:
                        print('[client] failed to decrypt session key:', e)
                elif mtype == 'message':
                    frm = msg.get('from')
                    payload = msg.get('payload')
                    print(f"\n[CIPHERTEXT] from {frm}: {payload}")
                    sk = session_keys.get(frm)
                    plaintext = None
                    if sk:
                        plaintext = aes_decrypt_b64(sk, payload)
                        if plaintext is None:
                            print('[client] AES decrypt failed')
                        else:
                            print(f"[PLAINTEXT] from {frm}: {plaintext}")
                    else:
                        print('[client] no session key for', frm)
                    entry = {"timestamp": datetime.utcnow().isoformat() + "Z", "type": "message_received", "from": frm, "to": username, "ciphertext": payload, "plaintext": plaintext}
                    save_messages(username, entry)
                elif mtype == 'registered':
                    pass
                else:
                    print('[client] unknown message type:', mtype)
    except Exception as e:
        print('[client] listen loop error:', e)


def main():
    import sys
    if len(sys.argv) < 2:
        print('Usage: python client.py <username>')
        return
    username = sys.argv[1]
    priv, pub = load_keys(username)
    pub_pem_str = pub.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo).decode('utf-8')

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    # register
    reg = {'type': 'register', 'username': username, 'public_key': pub_pem_str}
    send_json(sock, reg)
    print(f"[client:{username}] connected and registered with server")

    session_keys: Dict[str, bytes] = {}

    t = threading.Thread(target=listen_loop, args=(sock, username, priv, session_keys), daemon=True)
    t.start()

    try:
        while True:
            line = input('> ').strip()
            if not line:
                continue
            parts = line.split(' ', 2)
            cmd = parts[0].lower()
            if cmd == 'exit':
                break
            elif cmd == 'start_session' and len(parts) >= 2:
                target = parts[1]
                req = {'type': 'request_pub', 'username': username, 'target': target}
                send_json(sock, req)
                import time
                time.sleep(0.2)
                fname = f"{target}_public_from_server.pem"
                if not os.path.exists(fname):
                    print('[client] no public key available for', target)
                    continue
                with open(fname, 'rb') as f:
                    target_pub = f.read().decode('utf-8')
                aes_key = secrets.token_bytes(32)
                enc = rsa_encrypt_pub_pem(target_pub, aes_key)
                msg = {'type': 'session_key', 'from': username, 'to': target, 'payload': enc}
                send_json(sock, msg)
                session_keys[target] = aes_key
                print(f"[client] session key generated and sent to {target}")
                entry = {"timestamp": datetime.utcnow().isoformat() + "Z", "type": "session_key_sent", "from": username, "to": target, "ciphertext": enc, "plaintext": "<session key sent>"}
                save_messages(username, entry)
            elif cmd == 'send' and len(parts) >= 3:
                target = parts[1]
                message = parts[2]
                sk = session_keys.get(target)
                if not sk:
                    print('[client] no session key for', target, '— run start_session first')
                    continue
                payload = aes_encrypt_b64(sk, message)
                msg = {'type': 'message', 'from': username, 'to': target, 'payload': payload}
                send_json(sock, msg)
                print('[client] encrypted message sent')
                entry = {"timestamp": datetime.utcnow().isoformat() + "Z", "type": "message_sent", "from": username, "to": target, "ciphertext": payload, "plaintext": message}
                save_messages(username, entry)
            else:
                print('Commands: start_session <target>, send <target> <message>, exit')
    finally:
        try:
            sock.close()
        except Exception:
            pass


if __name__ == '__main__':
    main()
