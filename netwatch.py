#!/usr/bin/env python3
"""
netwatch - a small live network viewer for Windows.

It shows the traffic of THIS computer only.
It can not read HTTPS contents.
Run it as administrator. See README.md for the setup steps.
"""

import argparse
import csv
import datetime as dt
import os
import queue
import select
import sys
import threading
import time
from collections import Counter

APP = "netwatch"
VERSION = "1.0"

# ANSI colors. They are switched off when the console does not accept them.
COLORS = {"red": "", "yellow": "", "dim": "", "reset": ""}

# Ports that send data without protection. Level 2 = red line.
PLAIN_PORTS = {
    21: "FTP, no lock",
    23: "Telnet, no lock",
    25: "SMTP, no lock",
    80: "HTTP, no lock",
    110: "POP3, no lock",
    143: "IMAP, no lock",
    8000: "HTTP, no lock",
    8080: "HTTP, no lock",
    8888: "HTTP, no lock",
}

# Common ports with a short name. Level 0.
KNOWN_PORTS = {
    22: "SSH",
    53: "DNS",
    123: "NTP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP starttls",
    853: "DNS over TLS",
    993: "IMAPS",
    995: "POP3S",
    3389: "RDP",
    5353: "mDNS",
}

HELP_LINES = [
    "keys:  f = filter (IP, port or site name)",
    "       c = clear filter",
    "       p = pause or resume the list",
    "       s = summary and log file path",
    "       h = this help",
    "       q = quit",
]


def enable_colors():
    """Turn on colors. On Windows this needs a small console switch."""
    if os.name == "nt":
        try:
            import ctypes

            kernel = ctypes.windll.kernel32
            handle = kernel.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if not kernel.GetConsoleMode(handle, ctypes.byref(mode)):
                return
            if not kernel.SetConsoleMode(handle, mode.value | 0x0004):
                return
        except Exception:
            return
    COLORS.update(
        {
            "red": "\033[91m",
            "yellow": "\033[93m",
            "dim": "\033[2m",
            "reset": "\033[0m",
        }
    )


def is_admin():
    try:
        return bool(__import__("ctypes").windll.shell32.IsUserAnAdmin())
    except Exception:
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False


class Model:
    """Shared state: IP to site-name map, filled from the traffic itself."""

    def __init__(self):
        self.ip_names = {}
        self.lock = threading.Lock()

    def remember(self, ip, name):
        if not ip or not name:
            return
        with self.lock:
            self.ip_names[ip] = name

    def name_for(self, ip):
        with self.lock:
            return self.ip_names.get(ip, "")


def make_describe(model):
    """Return a function that turns one captured packet into one record."""
    from scapy.layers.dns import DNS
    from scapy.layers.inet import ICMP, IP, TCP, UDP

    def describe(pkt):
        if IP not in pkt:
            return None

        ip = pkt[IP]
        rec = {
            "when": dt.datetime.now().strftime("%H:%M:%S"),
            "src": ip.src,
            "sport": "",
            "dst": ip.dst,
            "dport": "",
            "proto": "IP",
            "size": len(pkt),
            "name": "",
            "note": "",
            "level": 0,
        }
        payload = b""

        if TCP in pkt:
            seg = pkt[TCP]
            rec["proto"] = "TCP"
            rec["sport"], rec["dport"] = seg.sport, seg.dport
            payload = bytes(seg.payload)
            if seg.flags & 0x02 and not seg.flags & 0x10:
                rec["note"] = "open connection"
        elif UDP in pkt:
            seg = pkt[UDP]
            rec["proto"] = "UDP"
            rec["sport"], rec["dport"] = seg.sport, seg.dport
            payload = bytes(seg.payload)
        elif ICMP in pkt:
            rec["proto"] = "ICMP"
            rec["note"] = "ICMP type %s" % pkt[ICMP].type

        # Port name and risk level.
        for port in (rec["dport"], rec["sport"]):
            if port in PLAIN_PORTS:
                rec["note"] = PLAIN_PORTS[port]
                rec["level"] = 2
                break
            if port in KNOWN_PORTS:
                rec["note"] = KNOWN_PORTS[port]
                break

        # Data that starts like old HTTP is never protected.
        head = payload[:8]
        if head.startswith(b"HTTP/") or head[:4] in (b"GET ", b"POST", b"HEAD", b"PUT "):
            rec["note"] = "HTTP, no lock"
            rec["level"] = 2

        # DNS: read the site names, and learn IP to name pairs.
        if DNS in pkt:
            dns = pkt[DNS]
            name = ""
            try:
                if dns.qd is not None:
                    name = dns.qd.qname.decode(errors="replace").rstrip(".")
                    rec["name"] = name
                if dns.qr and dns.an is not None:
                    ans = dns.an
                    hops = 0
                    while ans is not None and hops < 8:
                        if getattr(ans, "type", None) == 1 and hasattr(ans, "rdata"):
                            target = ans.rrname.decode(errors="replace").rstrip(".")
                            model.remember(str(ans.rdata), target)
                        ans = ans.payload if hasattr(ans, "payload") else None
                        hops += 1
                if rec["note"] in ("", "open connection"):
                    rec["note"] = "DNS " + ("answer" if dns.qr else "question")
            except Exception:
                pass

        if not rec["name"]:
            rec["name"] = model.name_for(rec["dst"]) or model.name_for(rec["src"])

        return rec

    return describe


class Stats:
    """Counters, spike check and port-scan check."""

    def __init__(self):
        self.lock = threading.Lock()
        self.total = 0
        self.nbytes = 0
        self.buckets = {}
        self.scan = {}
        self.top = Counter()
        self.last_spike = 0.0
        self.last_scan = 0.0

    def add(self, rec):
        warnings = []
        now = time.monotonic()
        sec = int(now)
        with self.lock:
            self.total += 1
            self.nbytes += rec["size"]
            self.buckets[sec] = self.buckets.get(sec, 0) + 1
            for old in [s for s in self.buckets if s < sec - 120]:
                del self.buckets[old]

            label = rec["dst"] if rec["dport"] == "" else "%s:%s" % (rec["dst"], rec["dport"])
            self.top[label] += 1

            current = self.buckets.get(sec, 0)
            last60 = sum(v for s, v in self.buckets.items() if s >= sec - 59)
            average = last60 / 60.0
            if current >= 60 and average >= 2 and current > 4 * average and now - self.last_spike > 10:
                self.last_spike = now
                warnings.append(
                    "traffic jump: %d packets in 1 s, normal is about %.0f/s" % (current, average)
                )

            if rec["proto"] == "TCP" and rec["dport"] != "":
                ports = self.scan.setdefault(rec["src"], {})
                ports[int(rec["dport"])] = now
                for port in [p for p, t in ports.items() if now - t > 10]:
                    del ports[port]
                if len(ports) >= 15 and now - self.last_scan > 30:
                    self.last_scan = now
                    warnings.append(
                        "possible port scan from %s, %d ports in 10 s" % (rec["src"], len(ports))
                    )
        return warnings

    def summary(self):
        with self.lock:
            sec = int(time.monotonic())
            last60 = sum(v for s, v in self.buckets.items() if s >= sec - 59)
            return self.total, self.nbytes, last60, self.top.most_common(5)


class App:
    def __init__(self):
        self.stop = threading.Event()
        self.paused = False
        self.prompting = False
        self.filter = ""
        self.print_lock = threading.Lock()
        self.stats = Stats()
        self.log_path = ""
        self.writer = None
        self.log_file = None
        self.capture_error = ""


def say(app, text):
    with app.print_lock:
        print(text, flush=True)


def format_record(rec):
    src = rec["src"] + ("" if rec["sport"] == "" else ":%s" % rec["sport"])
    dst = rec["dst"] + ("" if rec["dport"] == "" else ":%s" % rec["dport"])
    name = rec["name"][:26]
    line = "%s  %-23.23s -> %-23.23s %-4s %6dB  %-26s %s" % (
        rec["when"],
        src,
        dst,
        rec["proto"],
        rec["size"],
        name,
        rec["note"],
    )
    if rec["level"] == 2:
        return COLORS["red"] + line + COLORS["reset"]
    if rec["level"] == 1:
        return COLORS["yellow"] + line + COLORS["reset"]
    if rec["note"].startswith("DNS") or "HTTPS" in rec["note"]:
        return COLORS["dim"] + line + COLORS["reset"]
    return line


def matches(app, rec):
    if not app.filter:
        return True
    text = app.filter
    fields = [
        rec["src"],
        rec["dst"],
        str(rec["sport"]),
        str(rec["dport"]),
        rec["proto"].lower(),
        rec["note"].lower(),
        rec["name"].lower(),
    ]
    return any(text in field for field in fields)


def make_log_path():
    folder = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
    os.makedirs(folder, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    return os.path.join(folder, "netwatch-%s.csv" % stamp)


def write_log(app, rec):
    if app.writer is None:
        return
    try:
        app.writer.writerow(
            [
                dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                rec["src"],
                rec["sport"],
                rec["dst"],
                rec["dport"],
                rec["proto"],
                rec["size"],
                rec["name"],
                rec["note"],
            ]
        )
    except Exception:
        pass


def show_summary(app):
    total, nbytes, last60, top = app.stats.summary()
    lines = [
        "",
        "packets: %d   data: %.1f MB   rate: %.0f/s over the last minute" % (total, nbytes / 1048576, last60 / 60.0),
    ]
    if top:
        lines.append("most traffic:")
        for label, count in top:
            lines.append("  %8d packets  %s" % (count, label))
    lines.append("log file: %s" % app.log_path)
    lines.append("")
    say(app, "\n".join(lines))


def show_help(app):
    say(app, "\n" + "\n".join(HELP_LINES) + "\n")


def ask_filter(app):
    app.prompting = True
    time.sleep(0.15)
    try:
        text = input("\nFilter (IP, port or site name, empty = off): ").strip()
    except (EOFError, KeyboardInterrupt):
        text = app.filter
    app.filter = text.lower()
    app.prompting = False
    say(app, "filter: %s" % (app.filter or "off"))


def handle_key(app, key):
    key = key.lower()
    if key == "q":
        app.stop.set()
    elif key == "p":
        app.paused = not app.paused
        say(app, "paused" if app.paused else "running")
    elif key == "f":
        ask_filter(app)
    elif key == "c":
        app.filter = ""
        say(app, "filter: off")
    elif key == "s":
        show_summary(app)
    elif key in ("h", "?"):
        show_help(app)


def keyboard_loop(app):
    if os.name == "nt":
        import msvcrt

        while not app.stop.is_set():
            if msvcrt.kbhit():
                key = msvcrt.getwch()
                if key in ("\x00", "\xe0"):
                    msvcrt.getwch()
                    continue
                handle_key(app, key)
            time.sleep(0.05)
        return

    try:
        import termios
        import tty

        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        tty.setcbreak(fd)
        try:
            while not app.stop.is_set():
                ready, _, _ = select.select([sys.stdin], [], [], 0.2)
                if ready:
                    key = sys.stdin.read(1)
                    if not key:
                        break
                    handle_key(app, key)
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
    except Exception:
        pass


def capture_loop(app, describe, iface, packets):
    from scapy.all import sniff

    def on_packet(pkt):
        if app.stop.is_set():
            return
        rec = describe(pkt)
        if rec is None:
            return
        rec["warnings"] = app.stats.add(rec)
        packets.put(rec)

    try:
        sniff(iface=iface, prn=on_packet, store=False)
    except Exception as exc:
        app.capture_error = str(exc)
        app.stop.set()


def print_header(app, iface):
    say(app, "")
    say(app, "%s %s - live view of this computer's traffic" % (APP, VERSION))
    say(app, "Only THIS computer is visible. HTTPS contents stay hidden.")
    say(app, "interface: %s" % (iface or "all"))
    say(app, "log file:  %s" % app.log_path)
    for line in HELP_LINES:
        say(app, line)
    say(app, "-" * 100)


def run_capture(app, describe, iface):
    packets = queue.Queue()
    app.log_file = open(app.log_path, "w", newline="", encoding="utf-8")
    app.writer = csv.writer(app.log_file)
    app.writer.writerow(
        ["time", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "bytes", "site", "note"]
    )

    print_header(app, iface)
    threading.Thread(target=keyboard_loop, args=(app,), daemon=True).start()
    threading.Thread(target=capture_loop, args=(app, describe, iface, packets), daemon=True).start()

    try:
        while not app.stop.is_set():
            try:
                rec = packets.get(timeout=0.2)
            except queue.Empty:
                continue
            write_log(app, rec)
            if app.paused or app.prompting:
                continue
            if matches(app, rec):
                say(app, format_record(rec))
            for warning in rec.get("warnings", []):
                say(app, COLORS["yellow"] + "  ! " + warning + COLORS["reset"])
    except KeyboardInterrupt:
        app.stop.set()

    if app.capture_error:
        say(app, "capture stopped with an error: %s" % app.capture_error)
        say(app, "On Windows this usually means Npcap is not installed, or you are not an administrator.")
    if app.log_file:
        app.log_file.close()
    show_summary(app)
    say(app, "stopped. The log file stays on your disk.")


def list_interfaces():
    from scapy.all import get_if_list

    print("network interfaces on this computer:")
    for name in get_if_list():
        print("  " + str(name))
    print("")
    print("Start with:  python netwatch.py --iface \"<name>\"")
    print("If you leave it empty, the tool uses the default interface.")


def selftest(describe):
    """Feed made-up packets through the reader. No network needed."""
    from scapy.layers.dns import DNS, DNSQR, DNSRR
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.packet import Raw

    checks = []

    https = IP(src="192.168.1.10", dst="142.250.185.78") / TCP(sport=51234, dport=443) / Raw(b"hello")
    rec = describe(https)
    checks.append(("HTTPS packet is read", rec["dport"] == 443 and rec["proto"] == "TCP"))

    http = (
        IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=51235, dport=80)
        / Raw(b"GET / HTTP/1.1\r\nHost: example.com\r\n")
    )
    rec = describe(http)
    checks.append(("plain HTTP is marked red", rec["level"] == 2 and "HTTP" in rec["note"]))

    query = (
        IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=5353, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.com"))
    )
    rec = describe(query)
    checks.append(("DNS question shows the name", rec["name"] == "example.com"))

    answer = (
        IP(src="8.8.8.8", dst="192.168.1.10")
        / UDP(sport=53, dport=5353)
        / DNS(qr=1, qd=DNSQR(qname="example.com"), an=DNSRR(rrname="example.com.", type="A", rdata="93.184.216.34"))
    )
    describe(answer)
    known = describe(http)
    checks.append(("learned name is reused", known["name"] == "example.com"))

    telnet = IP(src="192.168.1.10", dst="192.168.1.20") / TCP(sport=51236, dport=23) / Raw(b"\r\n")
    rec = describe(telnet)
    checks.append(("Telnet is marked red", rec["level"] == 2))

    stats = Stats()
    warnings = []
    for port in range(1000, 1030):
        warnings += stats.add(
            {
                "src": "192.168.1.99",
                "dst": "192.168.1.10",
                "sport": 40000 + port,
                "dport": port,
                "proto": "TCP",
                "size": 60,
                "name": "",
                "note": "",
                "level": 0,
            }
        )
    checks.append(("port scan is reported", any("scan" in w for w in warnings)))

    ok = True
    for name, passed in checks:
        print(("PASS  " if passed else "FAIL  ") + name)
        ok = ok and passed
    print("")
    print("all checks passed" if ok else "some checks failed")
    return 0 if ok else 1


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog=APP,
        description="Show the network traffic of this computer, live.",
        epilog="Run as administrator. On Windows, Npcap must be installed.",
    )
    parser.add_argument("--iface", default=None, help="network interface to watch (default: all)")
    parser.add_argument("--list-ifaces", action="store_true", help="print the interfaces and stop")
    parser.add_argument("--selftest", action="store_true", help="check the reader with made-up packets")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    enable_colors()

    if args.list_ifaces:
        list_interfaces()
        return 0

    try:
        import scapy  # noqa: F401
    except ImportError:
        print("Scapy is not installed.")
        print("Run this first:  python -m pip install -r requirements.txt")
        return 2

    model = Model()
    describe = make_describe(model)

    if args.selftest:
        return selftest(describe)

    if not is_admin():
        print("Note: you are not an administrator. Windows will probably block packet capture.")
        print("Close this window and run start-netwatch.bat, which asks for admin rights.")
        print("")

    app = App()
    app.log_path = make_log_path()
    run_capture(app, describe, args.iface)
    return 0


if __name__ == "__main__":
    sys.exit(main())
