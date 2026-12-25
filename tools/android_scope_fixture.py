#!/usr/bin/env python3
"""Synthetic CI fixture; binds only the disposable runner's private interface."""
import argparse
import socket
import socketserver
import struct
import threading
from pathlib import Path

p = argparse.ArgumentParser()
p.add_argument("--host", required=True)
p.add_argument("--ready", required=True, type=Path)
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
        operation = self.request.recv(1)
        if operation == b"Q":
            print("TCP_FIXTURE_Q", flush=True)
            self.request.sendall(b"R")
            try:
                self.request.recv(1)
            except OSError:
                pass
        elif operation in (b"P", b"C", b"L"):
            print("TCP_FIXTURE_" + operation.decode("ascii"), flush=True)
            body = bytes((i * 31 + 7) & 255 for i in range(32768))
            if operation == b"C":
                body = bytes([body[0] ^ 1]) + body[1:]
            if operation == b"L":
                self.request.sendall(body[:4096])
                # Stop after the first chunk; the client disables Wi-Fi before continuing.
                try:
                    self.request.recv(1)
                except OSError:
                    pass
            else:
                self.request.sendall(body)
                self.request.shutdown(socket.SHUT_WR)

with socketserver.ThreadingUDPServer((args.host, 53), DNS) as dns, \
     socketserver.ThreadingTCPServer((args.host, 0), TCP) as tcp:
    threading.Thread(target=dns.serve_forever, daemon=True).start()
    # Host process runs with elevated bind privilege; keep the ready file readable.
    args.ready.write_text(str(tcp.server_address[1]))
    args.ready.chmod(0o644)
    tcp.serve_forever()
