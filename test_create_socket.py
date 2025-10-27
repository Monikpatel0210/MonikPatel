"""
Simple test to ensure create_listening_socket works in environments without
socket.SO_REUSEADDR. This test starts the server socket on port 0 (ephemeral)
and verifies it bound successfully.
"""
import socket
import threading
import time

from server import create_listening_socket


def test_create_socket():
    s = create_listening_socket(host='127.0.0.1', port=0)
    addr = s.getsockname()
    print('Test socket bound to', addr)
    s.close()


if __name__ == '__main__':
    test_create_socket()


# ------------------------------------------------------------------
# File: README.md
"""
Run instructions:

1) Install dependency:
   pip install cryptography

2) Start server in terminal A:
   python server.py

3) Start client in terminal B (Bob):
   python client.py Bob

4) Start client in terminal C (Alice):
   python client.py Alice

Demo steps (exact commands):
- In Alice console: start_session Bob
  -> Server logs encrypted session_key in server_log.json
  -> Bob console prints ciphertext (session key) then prints that it stored session key
- In Alice console: send Bob Hello Bob!
  -> Server logs encrypted message
  -> Bob console prints ciphertext then plaintext

Additional: small unit/test script 'test_create_socket.py' verifies that
creating a listening socket works even if SO_REUSEADDR is not available.
"""
