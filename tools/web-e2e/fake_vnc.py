#!/usr/bin/env python3
"""浏览器端到端测试用的最小 VNC 服务端（M11.6，R78），行为和 nexus_net_core::rfb::TestServer 一样：
协议 3.8、不认证、画面 64x48 一片蓝色；按下一个键，颜色换成由键码决定的颜色；左键点击画一个白点。

用法：fake_vnc.py <端口>（只监听 127.0.0.1）
"""
import socketserver
import struct
import sys

W, H = 64, 48
PIXEL_FORMAT = bytes([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0])


def color_for(keysym):
    k = struct.pack("<I", keysym)
    return (k[0], (k[1] + 0x40) & 0xFF, 0x80)


class Handler(socketserver.BaseRequestHandler):
    def read(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.request.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf += chunk
        return buf

    def frame(self):
        out = bytearray(b"\x00\x00" + struct.pack(">H", 1) + struct.pack(">HHHHi", 0, 0, W, H, 0))
        for y in range(H):
            for x in range(W):
                r, g, b = (255, 255, 255) if (x, y) in self.dots else self.color
                out += bytes([r, g, b, 0])
        self.request.sendall(out)

    def handle(self):
        self.color, self.dots = (0, 0, 255), set()
        dirty, wanted = True, False
        try:
            self.request.sendall(b"RFB 003.008\n")
            if self.read(12) != b"RFB 003.008\n":
                return
            self.request.sendall(b"\x01\x01")
            if self.read(1) != b"\x01":
                return
            self.request.sendall(struct.pack(">I", 0))
            self.read(1)
            name = b"nexus-test"
            self.request.sendall(struct.pack(">HH", W, H) + PIXEL_FORMAT + struct.pack(">I", len(name)) + name)
            while True:
                kind = self.read(1)[0]
                if kind == 0:
                    self.read(19)
                elif kind == 2:
                    _, n = struct.unpack(">BH", self.read(3))
                    self.read(4 * n)
                elif kind == 3:
                    incremental = self.read(9)[0]
                    wanted = True
                    dirty = dirty or incremental == 0
                elif kind == 4:
                    down, _, keysym = struct.unpack(">BHI", self.read(7))
                    if down:
                        self.color, dirty = color_for(keysym), True
                elif kind == 5:
                    buttons, x, y = struct.unpack(">BHH", self.read(5))
                    if buttons & 1 and x < W and y < H and (x, y) not in self.dots:
                        self.dots.add((x, y))
                        dirty = True
                elif kind == 6:
                    self.read(3)
                    (n,) = struct.unpack(">I", self.read(4))
                    self.read(n)
                else:
                    return
                if wanted and dirty:
                    wanted, dirty = False, False
                    self.frame()
        except (EOFError, ConnectionError):
            return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
