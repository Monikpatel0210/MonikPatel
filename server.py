# File: server.py
"""
Relay server for the E2EE chat assignment.

This server avoids using socket.SO_REUSEADDR unconditionally (to prevent
AttributeError in restricted or unusual Python builds). It uses newline-delimited
JSON messages so partial reads are handled safely.

Messages supported:
- register: {"type":"register", "username": "Alice", "public_key": "<PEM>"}
- request_pub: {"type":"request_pub", "username": "Alice", "target": "Bob"}
- session_key: {"type":"session_key", "from":"Alice", "to":"Bob", "payload":"<base64>"}
- message: {"type":"message", "from":"Alice", "to":"Bob", "payload":"<base64>"}

Logs encrypted payloads to server_log.json but never decrypts anything.
"""

import socket
import threading
import json
from datetime import datetime
from typing import Dict, Tuple

HOST = '127.0.0.1'
PORT = 9000
BUFFER = 65536
SERVER_LOG = 'server_log.json'

lock = threading.Lock()
# username -> (conn, addr)
clients: Dict[str, Tuple[socket.socket, tuple]] = {}
# username -> public_key_pem string
public_keys: Dict[str, str] = {}


def save_server_log(entry: dict):
    """Thread-safe append to server_log.json"""
    with lock:
        try:
            with open(SERVER_LOG, 'r', encoding='utf-8') as f:
                logs = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            logs = []
        logs.append(entry)
        with open(SERVER_LOG, 'w', encoding='utf-8') as f:
            json.dump(logs, f, indent=2)


def send_json(conn: socket.socket, obj: dict):
    """Send a JSON object followed by newline for framing."""
    data = (json.dumps(obj, separators=(",", ":")) + "\n").encode('utf-8')
    conn.sendall(data)


def handle_client(conn: socket.socket, addr):
    print(f"[server] connection from {addr}")
    buffer = b""
    username = None
    try:
        while True:
            chunk = conn.recv(BUFFER)
            if not chunk:
                break
            buffer += chunk
            # process full lines (newline-delimited JSON)
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                if not line:
                    continue
                try:
                    msg = json.loads(line.decode('utf-8'))
                except Exception as e:
                    print('[server] invalid json from', addr, e)
                    continue

                mtype = msg.get('type')
                if mtype == 'register':
                    username = msg.get('username')
                    pub = msg.get('public_key')
                    if username:
                        with lock:
                            clients[username] = (conn, addr)
                            if pub:
                                public_keys[username] = pub
                        print(f"[server] registered {username} from {addr}")
                        send_json(conn, {'type': 'registered', 'username': username})
                elif mtype == 'request_pub':
                    target = msg.get('target')
                    pub = public_keys.get(target)
                    resp = {'type': 'pub_response', 'target': target, 'public_key': pub}
                    send_json(conn, resp)
                elif mtype in ('session_key', 'message'):
                    to = msg.get('to')
                    frm = msg.get('from')
                    payload = msg.get('payload')
                    entry = {
                        'timestamp': datetime.utcnow().isoformat() + 'Z',
                        'type': mtype,
                        'from': frm,
                        'to': to,
                        'payload': payload,
                    }
                    print(f"[server] {mtype} from {frm} -> {to}")
                    save_server_log(entry)
                    with lock:
                        tup = clients.get(to)
                    if tup:
                        try:
                            send_json(tup[0], msg)
                        except Exception as e:
                            print('[server] failed to forward to', to, e)
                    else:
                        print('[server] recipient not connected:', to)
                else:
                    print('[server] unknown message type:', mtype)
    except Exception as e:
        print('[server] connection error', e)
    finally:
        if username:
            with lock:
                clients.pop(username, None)
                public_keys.pop(username, None)
        try:
            conn.close()
        except Exception:
            pass
        print(f"[server] connection closed {addr}")


def create_listening_socket(host=HOST, port=PORT):
    """Create, bind and listen on a socket.

    This checks whether socket.SO_REUSEADDR exists before using it to avoid
    AttributeError in restricted environments.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # only attempt to set option if attribute exists
    if hasattr(socket, 'SO_REUSEADDR'):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        except Exception:
            # ignore failures to set the option
            pass
    s.bind((host, port))
    s.listen()
    return s


def start_server(host=HOST, port=PORT):
    s = create_listening_socket(host, port)
    bound = s.getsockname()
    print(f"[server] listening on {bound[0]}:{bound[1]}")
    try:
        while True:
            conn, addr = s.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        print('[server] shutting down')
    finally:
        s.close()


if __name__ == '__main__':
    start_server()
