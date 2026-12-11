#!/usr/bin/env python3
# covers: R186
"""用户态链路仿真：在路由命名空间里经 TUN 转发 IPv4 包，按 (源子网, 目的子网) 加单向延迟、丢包、阻断。
内核没有 netem 时用它代替。配置文件（JSON）每 0.5 秒重读：
{"links": {"10.90.1": {"delay_ms": 20, "loss": 0.01}, ...}, "block": [["10.90.1", "10.90.3"]]}
包的延迟 = 源链路延迟 + 目的链路延迟；丢包概率按两段独立叠加；同一对之间保持先后顺序。"""
import fcntl, heapq, json, os, random, struct, sys, threading, time

TUNSETIFF = 0x400454CA
IFF_TUN, IFF_NO_PI = 0x0001, 0x1000

def open_tun(name):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", name.encode(), IFF_TUN | IFF_NO_PI))
    return fd

def main():
    name, cfg_path = sys.argv[1], sys.argv[2]
    fd = open_tun(name)
    cfg = {"links": {}, "block": []}
    mtime = [0]
    def reload():
        nonlocal cfg
        try:
            m = os.stat(cfg_path).st_mtime
            if m != mtime[0]:
                mtime[0] = m
                cfg = json.load(open(cfg_path))
        except Exception as e:
            print("config:", e, file=sys.stderr)
    reload()
    heap, cv, seq, last = [], threading.Condition(), [0], {}
    stats = {"in": 0, "drop": 0, "block": 0}
    def writer():
        while True:
            with cv:
                while not heap:
                    cv.wait()
                due, _, pkt = heap[0]
                now = time.monotonic()
                if due > now:
                    cv.wait(due - now)
                    continue
                heapq.heappop(heap)
            try:
                os.write(fd, pkt)
            except OSError:
                pass
    threading.Thread(target=writer, daemon=True).start()
    next_reload = time.monotonic() + 0.5
    while True:
        pkt = os.read(fd, 65536)
        now = time.monotonic()
        if now > next_reload:
            reload(); next_reload = now + 0.5
        if len(pkt) < 20 or pkt[0] >> 4 != 4:
            continue
        stats["in"] += 1
        s = ".".join(map(str, pkt[12:15])); d = ".".join(map(str, pkt[16:19]))
        if [s, d] in cfg["block"] or [d, s] in cfg["block"]:
            stats["block"] += 1
            continue
        ls, ld = cfg["links"].get(s, {}), cfg["links"].get(d, {})
        loss = 1 - (1 - ls.get("loss", 0)) * (1 - ld.get("loss", 0))
        if loss and random.random() < loss:
            stats["drop"] += 1
            continue
        delay = (ls.get("delay_ms", 0) + ld.get("delay_ms", 0)) / 1000
        due = max(now + delay, last.get((s, d), 0))
        last[(s, d)] = due
        with cv:
            seq[0] += 1
            heapq.heappush(heap, (due, seq[0], pkt))
            cv.notify()

main()
