#!/usr/bin/env python3
"""Synthetic CI fixture; binds only the disposable runner's private interface."""
import argparse
import socket
import socketserver
import ssl
import struct
import subprocess
import re
import threading
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("--host", required=True)
p.add_argument("--ready", required=True, type=Path)
p.add_argument("--tls-dir", required=True, type=Path)
p.add_argument("--adb", required=True, type=Path)
p.add_argument("--ui-marker", required=True, type=Path)
args = p.parse_args()
address = socket.inet_aton(args.host)

class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if len(data) < 17:
            return
        end = 12
        labels = []
        while end < len(data) and data[end]:
            n = data[end]
            end += 1
            if n > 63 or end + n > len(data):
                return
            labels.append(data[end:end+n].lower())
            end += n
        end += 1
        if end + 4 > len(data):
            return
        qtype, qclass = struct.unpack("!HH", data[end:end+4])
        name = b".".join(labels)
        question = data[12:end+4]
        if name in (b"scope-blackhole.test", b"scope-cancel.test") and qclass == 1:
            print("DNS_FIXTURE_DROP" if name == b"scope-blackhole.test" else "DNS_FIXTURE_CANCEL", flush=True)
            return  # intentionally no reply; the scoped deadline must cancel
        match = name == b"scope-fixture.test" and qclass == 1
        answer = b""
        if match and qtype == 1:
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + address
            print("DNS_FIXTURE_A", flush=True)
        flags = 0x8180 if match else 0x8183
        sock.sendto(data[:2] + struct.pack("!HHHHH", flags, 1, bool(answer), 0, 0) + question + answer,
                    self.client_address)

class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(35)
        mode = getattr(self.server, "tls_mode", None)
        if mode:
            if args.ui_marker.is_file():
                try:
                    pin = args.ui_marker.read_text().strip()
                    assert mode == "GOOD" and re.fullmatch(r"[0-9a-f]{64}", pin)
                    result = subprocess.run([str(args.adb), "-s", "emulator-5554", "shell", "cat",
                        "/data/data/link.bewith.nexus/files/workspace-download.request"],
                        capture_output=True, text=True, timeout=10, check=True)
                    lines = result.stdout.splitlines()
                    assert all(value in lines for value in ("mode=registered-source", "source_id=fixture-ui",
                        "source_revision=1", "commit=" + pin, "path=registered-fixture\\:/ui.bin"))
                    assert sum(bool(re.fullmatch(r"job=[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", line)) for line in lines) == 1
                    print("UI_PERSISTED_BEFORE_TLS", flush=True)
                except Exception:
                    print("UI_PERSISTENCE_DENIED", flush=True)
                    return
            print("TLS_ATTEMPT_" + mode, flush=True)
            try:
                self.request = self.server.tls_context.wrap_socket(self.request, server_side=True)
                print("TLS_HANDSHAKE_" + mode, flush=True)
            except (ssl.SSLError, OSError):
                print("TLS_REJECT_" + mode, flush=True)
                return
        operation = self.request.recv(1)
        if mode:
            print(("TLS_APP_BYTES_" if operation else "TLS_NO_APP_BYTES_") + mode, flush=True)
        if operation == b"G":
            # Android NetworkMonitor must really reach this endpoint. A bounded
            # request parser serves only this test path; no public DNS forwarding.
            request = operation
            while b"\r\n\r\n" not in request and len(request) < 4096:
                chunk = self.request.recv(min(512, 4096 - len(request)))
                if not chunk:
                    return
                request += chunk
            if request.split(b"\r\n", 1)[0] in (b"GET /scope-validation HTTP/1.1", b"GET /scope-validation HTTP/1.0"):
                self.request.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                print("VALIDATION_FIXTURE_HTTP_204", flush=True)
            else:
                # Only exact fixed test HTTP routes and the expected Host are served.
                for route in b"PCLRDTESU":
                    op = bytes([route])
                    expected = (b"GET /pinned/" + op + b" HTTP/1.1\r\nHost: scope-fixture.test:"
                                + str(self.server.server_address[1]).encode("ascii")
                                + b"\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n")
                    if request == expected:
                        self.pinned(op)
                        break
            return
        if operation == b"Q":
            print("TCP_FIXTURE_Q", flush=True)
            self.request.sendall(b"R")
            try:
                self.request.recv(1)
            except OSError:
                pass
    def pinned(self, operation):
        mode = getattr(self.server, "tls_mode", None)
        print(("TLS_FIXTURE_" + mode + "_" if mode else "HTTP_FIXTURE_") + operation.decode("ascii"), flush=True)
        body = bytes((i * 31 + 7) & 255 for i in range(32768))
        header = b"HTTP/1.1 200 OK\r\nContent-Length: 32768\r\nConnection: close\r\n\r\n"
        if operation == b"U":
            body = bytes((i * 13 + 11) & 255 for i in range(32768))
        elif operation == b"R":
            # No external destination: a redirect must not be followed even to the same source.
            header = b"HTTP/1.1 302 Found\r\nLocation: /pinned/P\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            body = b""
        elif operation == b"D":
            header = header.replace(b"Connection:", b"Content-Length: 32768\r\nConnection:")
        elif operation == b"T":
            header = header.replace(b"Content-Length: 32768", b"Transfer-Encoding: chunked")
            body = b"0\r\n\r\n"
        elif operation == b"C":
            body = bytes([body[0] ^ 1]) + body[1:]
        elif operation == b"E":
            body += b"X"
        elif operation == b"S":
            body = body[:-1]
        elif operation == b"L":
            body = body[:4096]
        try:
            self.request.sendall(header + body)
            if operation == b"L":
                # Wait until Wi-Fi is disabled during the staged download.
                self.request.recv(1)
            else:
                if mode:
                    self.request.unwrap().close()
                else:
                    self.request.shutdown(socket.SHUT_WR)
        except OSError:
            # Negative response tests intentionally close as soon as framing is rejected.
            pass

with socketserver.ThreadingUDPServer((args.host, 53), DNS) as dns, \
     socketserver.ThreadingTCPServer((args.host, 0), TCP) as tcp:
    threading.Thread(target=dns.serve_forever, daemon=True).start()
    # Host process runs with elevated bind privilege; keep the ready file readable.
    tls_servers = []
    for mode in ("GOOD", "WRONG_HOST", "UNTRUSTED", "ALTERNATE_LEAF"):
        server = socketserver.ThreadingTCPServer((args.host, 0), TCP)
        server.tls_mode = mode
        server.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
        server.tls_context.load_cert_chain(args.tls_dir / (mode + ".pem"), args.tls_dir / (mode + ".key"))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        tls_servers.append(server)
    args.ready.write_text(" ".join(str(server.server_address[1]) for server in [tcp] + tls_servers))
    args.ready.chmod(0o644)
    tcp.serve_forever()
