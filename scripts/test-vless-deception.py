#!/usr/bin/env python3
"""Host proof for the separate LN-31 transaction; no Android/DPI claims.

Builds shipped C code, observes the full cover via linker instrumentation, and
runs a real verified TLS + WebSocket + VLESS exchange through a loopback bridge.
TCP_MD5SIG rejects the cover at the local server (where TTL cannot expire).
No elevated privileges or internet are used. All artifacts live in a temp dir.
"""
import base64
import concurrent.futures
import hashlib
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
UUID = bytes.fromhex("00112233445566778899aabbccddeeff")
PAYLOAD = bytes(range(256)) * 256


def exact(sock, size):
    result = bytearray()
    while len(result) < size:
        data = sock.recv(size - len(result))
        if not data:
            raise EOFError(f"Truncated stream: {len(result)}/{size}")
        result.extend(data)
    return bytes(result)


def header(sock):
    result = bytearray()
    while not result.endswith(b"\r\n\r\n") and len(result) < 16384:
        result.extend(exact(sock, 1))
    assert result.endswith(b"\r\n\r\n")
    return bytes(result)


def frame(payload, masked):
    length = len(payload)
    prefix = bytes([0x82, (0x80 if masked else 0) | (length if length < 126 else 127)])
    if length >= 126:
        prefix += struct.pack("!Q", length)
    if not masked:
        return prefix + payload
    mask = b"\x12\x34\x56\x78"
    return prefix + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))


def read_frame(sock, masked):
    first, second = exact(sock, 2)
    assert first == 0x82 and bool(second & 128) == masked
    length = second & 127
    if length == 127:
        length = struct.unpack("!Q", exact(sock, 8))[0]
    elif length == 126:
        length = struct.unpack("!H", exact(sock, 2))[0]
    assert length <= 1_000_000
    mask = exact(sock, 4) if masked else None
    data = exact(sock, length)
    return bytes(b ^ mask[i % 4] for i, b in enumerate(data)) if mask else data


def exercise_tls(binary, directory):
    key, cert = directory / "key.pem", directory / "cert.pem"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=origin.example.org", "-addext", "subjectAltName=DNS:origin.example.org",
        "-keyout", str(key), "-out", str(cert),
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(cert, key)
    seen_sni = []
    server_ctx.set_servername_callback(lambda sock, name, ctx: seen_sni.append(name))
    client_ctx = ssl.create_default_context(cafile=str(cert))
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(8)
        def server():
            raw, _ = listener.accept()
            raw.settimeout(8)
            with server_ctx.wrap_socket(raw, server_side=True) as sock:
                request = header(sock)
                assert request.startswith(b"GET /vless HTTP/1.1\r\n")
                assert b"\r\nHost: ws.example.org\r\n" in request
                key_line = next(line for line in request.split(b"\r\n") if line.startswith(b"Sec-WebSocket-Key:"))
                accept = base64.b64encode(hashlib.sha1(key_line.split(b":", 1)[1].strip() + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
                sock.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
                data = read_frame(sock, True)
                # VLESS v0, UUID, addons=0, TCP CONNECT, port=443, IPv4 destination.
                assert data[:26] == b"\0" + UUID + b"\0\1\1\xbb\1\1\2\3\4"
                assert data[26:] == PAYLOAD
                sock.sendall(frame(b"\0\0" + PAYLOAD, False))
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            done = pool.submit(server)
            with subprocess.Popen([str(binary), "--bridge", str(listener.getsockname()[1])],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as bridge:
                try:
                    port = int(bridge.stdout.readline().strip())
                    with socket.create_connection(("127.0.0.1", port), timeout=8) as raw:
                        with client_ctx.wrap_socket(raw, server_hostname="origin.example.org") as sock:
                            nonce = base64.b64encode(os.urandom(16))
                            sock.sendall(b"GET /vless HTTP/1.1\r\nHost: ws.example.org\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + nonce + b"\r\n\r\n")
                            reply = header(sock)
                            expected = base64.b64encode(hashlib.sha1(nonce + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
                            assert reply.startswith(b"HTTP/1.1 101 ") and expected in reply
                            sock.sendall(frame(b"\0" + UUID + b"\0\1\1\xbb\1\1\2\3\4" + PAYLOAD, True))
                            assert read_frame(sock, False) == b"\0\0" + PAYLOAD
                    done.result(timeout=8)
                    assert seen_sni == ["origin.example.org"], seen_sni
                    assert bridge.wait(timeout=8) == 0, bridge.stderr.read()
                finally:
                    if bridge.poll() is None:
                        bridge.kill()
    print("PASS: real verified TLS, original SNI + independent WS Host, WS Accept, VLESS UUID and 64KiB bidirectional payload")


def main():
    with tempfile.TemporaryDirectory(prefix="arena-deception-") as temp:
        directory = Path(temp)
        binary = directory / "deception-test"
        subprocess.run([
            os.environ.get("CC", "cc"), "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-I" + str(ROOT / "core/shroudly/src"), str(ROOT / "core/test/test_vless_deception.c"),
            *(str(ROOT / f"core/shroudly/src/{name}.c") for name in ("deception", "fake", "proto", "strategy", "platform")),
            "-pthread", "-Wl,--wrap=vmsplice", "-Wl,--wrap=splice", "-Wl,--wrap=sock_wait_sent_drained",
            "-o", str(binary),
        ], check=True)
        subprocess.run([str(binary)], check=True, timeout=15)
        exercise_tls(binary, directory)


if __name__ == "__main__":
    main()
