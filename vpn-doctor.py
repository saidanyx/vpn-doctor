#!/usr/bin/env python3
from __future__ import annotations

import argparse
import copy
import errno
import glob
import json
import os
import random
import re
import shutil
import signal
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

VERSION = "1.0"
CFG_PATH = "/etc/vpn-doctor.json"
BIN_PATH = "/usr/local/bin/vpn-doctor"
UNIT_PATH = "/etc/systemd/system/vpn-doctor.service"

DEFAULTS = {
    "name": socket.gethostname(),
    "role": "ru",
    "interval": 60,
    "slow_every": 10,
    "data_dir": "/var/lib/vpn-doctor",
    "retention_days": 30,
    "proc_names": ["xray", "rw-core", "sing-box"],
    "inbound_ports": [443],
    "iface": "",
    "peers": [],
    "targets": [],
    "ping": [],
    "dns_name": "www.google.com",
    "ntp_servers": ["time.cloudflare.com", "pool.ntp.org"],
    "blob_port": 0,
    "blob_allow": [],
}

TCP_KEYS = [
    "Tcp.ActiveOpens", "Tcp.PassiveOpens", "Tcp.AttemptFails", "Tcp.EstabResets",
    "Tcp.InSegs", "Tcp.OutSegs", "Tcp.RetransSegs", "Tcp.InErrs", "Tcp.OutRsts",
    "TcpExt.ListenOverflows", "TcpExt.ListenDrops", "TcpExt.TCPTimeouts",
    "TcpExt.TCPSynRetrans", "TcpExt.TCPAbortOnTimeout", "TcpExt.TCPAbortOnData",
    "TcpExt.TCPAbortOnClose", "TcpExt.TCPAbortOnMemory", "TcpExt.TCPMemoryPressures",
    "TcpExt.TCPReqQFullDrop", "TcpExt.TCPReqQFullDoCookies", "TcpExt.SyncookiesSent",
    "TcpExt.TCPBacklogDrop", "TcpExt.TCPRcvQDrop", "TcpExt.PruneCalled",
    "Udp.InErrors", "Udp.RcvbufErrors", "Udp.SndbufErrors",
]

KLOG_PATTERNS = {
    "conntrack_full": re.compile(r"nf_conntrack: table full"),
    "syn_flood": re.compile(r"SYN flooding"),
    "tcp_oom": re.compile(r"TCP: out of memory|too many orphaned sockets"),
    "oom_kill": re.compile(r"Out of memory|oom-kill"),
    "neigh_overflow": re.compile(r"eighbour table overflow"),
    "nic_link": re.compile(r"Link is Down|link is down|NETDEV WATCHDOG"),
}

RE_RTT = re.compile(r"\brtt:([\d.]+)/")
RE_BSENT = re.compile(r"\bbytes_sent:(\d+)")
RE_BRETR = re.compile(r"\bbytes_retrans:(\d+)")


def read(path, default=""):
    try:
        with open(path) as f:
            return f.read()
    except Exception:
        return default


def run(cmd, timeout=10):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=timeout, universal_newlines=True)
        return p.stdout
    except Exception:
        return ""


def ms_since(t):
    return round((time.time() - t) * 1000, 1)


def parse_duration(s):
    s = str(s).strip().lower()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([smhd]?)", s)
    if not m:
        raise argparse.ArgumentTypeError("формат: 90s | 30m | 24h | 7d")
    return float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def is_ip(h):
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, h)
            return True
        except OSError:
            pass
    return False


def load_cfg(path):
    cfg = copy.deepcopy(DEFAULTS)
    if os.path.exists(path):
        with open(path) as f:
            cfg.update(json.load(f))
    else:
        print("! нет конфига %s — собираю только системные метрики (сделай init)" % path,
              file=sys.stderr)
    cfg["peers"] = [str(p) for p in cfg["peers"]]
    return cfg


def cpu_times():
    line = read("/proc/stat").splitlines()[0].split()
    return [int(x) for x in line[1:9]]


def parse_snmp():
    out = {}
    for path in ("/proc/net/snmp", "/proc/net/netstat"):
        lines = read(path).splitlines()
        for i in range(0, len(lines) - 1, 2):
            h, v = lines[i].split(), lines[i + 1].split()
            if not h or not v or h[0] != v[0]:
                continue
            pfx = h[0].rstrip(":")
            for k, val in zip(h[1:], v[1:]):
                try:
                    out[pfx + "." + k] = int(val)
                except ValueError:
                    pass
    return out


def softnet():
    drop = sq = 0
    for l in read("/proc/net/softnet_stat").splitlines():
        p = l.split()
        if len(p) >= 3:
            drop += int(p[1], 16)
            sq += int(p[2], 16)
    return {"drop": drop, "squeeze": sq}


def default_iface():
    for l in read("/proc/net/route").splitlines()[1:]:
        p = l.split()
        if len(p) > 2 and p[1] == "00000000":
            return p[0]
    return ""


def netdev(iface):
    for l in read("/proc/net/dev").splitlines()[2:]:
        name, _, rest = l.partition(":")
        f = rest.split()
        if name.strip() == iface and len(f) >= 12:
            return {"rx_bytes": int(f[0]), "rx_pkts": int(f[1]), "rx_errs": int(f[2]),
                    "rx_drop": int(f[3]), "tx_bytes": int(f[8]), "tx_pkts": int(f[9]),
                    "tx_errs": int(f[10]), "tx_drop": int(f[11])}
    return {}


def conntrack():
    gauge, cnt = {}, {}
    c = read("/proc/sys/net/netfilter/nf_conntrack_count").strip()
    m = read("/proc/sys/net/netfilter/nf_conntrack_max").strip()
    if c.isdigit() and m.isdigit():
        gauge = {"count": int(c), "max": int(m)}
    lines = read("/proc/net/stat/nf_conntrack").splitlines()
    if len(lines) > 1:
        hdr = lines[0].split()
        for l in lines[1:]:
            for k, v in zip(hdr, l.split()):
                if k in ("drop", "early_drop", "insert_failed"):
                    try:
                        cnt[k] = cnt.get(k, 0) + int(v, 16)
                    except ValueError:
                        pass
    return gauge, cnt


def meminfo():
    d = {}
    for l in read("/proc/meminfo").splitlines():
        k, _, v = l.partition(":")
        v = v.split()
        if v and v[0].isdigit():
            d[k] = int(v[0])
    out = {}
    if d.get("MemTotal"):
        out["avail_pct"] = round(100.0 * d.get("MemAvailable", 0) / d["MemTotal"], 1)
        out["total_mb"] = d["MemTotal"] // 1024
    out["swap_used_mb"] = (d.get("SwapTotal", 0) - d.get("SwapFree", 0)) // 1024
    return out


def psi():
    out = {}
    for k in ("cpu", "memory", "io"):
        m = re.search(r"some avg10=([\d.]+)", read("/proc/pressure/" + k))
        if m:
            out[k] = float(m.group(1))
    return out


def sockstat():
    out = {}
    for l in read("/proc/net/sockstat").splitlines():
        if l.startswith("TCP:"):
            p = l.split()[1:]
            out = {p[i]: int(p[i + 1]) for i in range(0, len(p) - 1, 2)}
    tm = read("/proc/sys/net/ipv4/tcp_mem").split()
    if len(tm) == 3:
        out["mem_pressure"] = int(tm[1])
    return out


def find_procs(names):
    res = []
    for d in os.listdir("/proc"):
        if d.isdigit() and read("/proc/%s/comm" % d).strip() in names:
            res.append(int(d))
    return res


def proc_info(names):
    pids = find_procs(names)
    if not pids:
        return {"running": False}, None
    fds = rss = thr = ticks = 0
    start = lim = None
    for pid in pids:
        try:
            fds = max(fds, len(os.listdir("/proc/%d/fd" % pid)))
        except Exception:
            pass
        st = read("/proc/%d/stat" % pid)
        rest = st[st.rfind(")") + 2:].split()
        if len(rest) > 19:
            ticks += int(rest[11]) + int(rest[12])
            thr += int(rest[17])
            start = int(rest[19]) if start is None else min(start, int(rest[19]))
        m = re.search(r"VmRSS:\s+(\d+)", read("/proc/%d/status" % pid))
        rss += int(m.group(1)) if m else 0
        m = re.search(r"Max open files\s+(\d+)", read("/proc/%d/limits" % pid))
        if m:
            lim = int(m.group(1)) if lim is None else min(lim, int(m.group(1)))
    return {"running": True, "pids": len(pids), "fds": fds, "fd_limit": lim,
            "rss_mb": rss // 1024, "threads": thr, "start": start}, ticks


def disk():
    try:
        s = os.statvfs("/")
        out = {"root_pct": round(100.0 * (1 - s.f_bavail / float(s.f_blocks)), 1)}
        if s.f_files:
            out["inode_pct"] = round(100.0 * (1 - s.f_favail / float(s.f_files)), 1)
        return out
    except Exception:
        return {}


def klog(since_ts):
    out = run(["journalctl", "-k", "--no-pager", "-o", "cat", "--since", "@%d" % int(since_ts)], 8)
    res = {}
    for line in out.splitlines():
        for k, rx in KLOG_PATTERNS.items():
            if rx.search(line):
                res[k] = res.get(k, 0) + 1
    return res


def split_addr(a):
    host, _, port = a.rpartition(":")
    host = host.strip("[]").split("%")[0]
    if host.startswith("::ffff:"):
        host = host[7:]
    return host, port


def ss_stats(cfg):
    inb = set(str(p) for p in cfg["inbound_ports"])
    peers = set(cfg["peers"])
    G = {k: {"n": 0, "ips": set(), "rtt": [], "bs": 0, "br": 0, "st": {}}
         for k in ("clients", "peer", "out")}
    dst = {}
    cur = None
    for line in run(["ss", "-H", "-tin"], 30).splitlines():
        if not line:
            continue
        if not line[0].isspace():
            cur = None
            p = line.split()
            if len(p) < 5:
                continue
            lh, lp = split_addr(p[3])
            rh, rp = split_addr(p[4])
            if rh.startswith("127.") or rh == "::1":
                continue
            g = G["peer" if rh in peers else ("clients" if lp in inb else "out")]
            if lp not in inb:
                dst[(rh, rp)] = dst.get((rh, rp), 0) + 1
            if p[0] == "ESTAB":
                g["n"] += 1
                g["ips"].add(rh)
                cur = g
            else:
                g["st"][p[0]] = g["st"].get(p[0], 0) + 1
        elif cur is not None:
            m = RE_RTT.search(line)
            if m:
                cur["rtt"].append(float(m.group(1)))
            m = RE_BSENT.search(line)
            if m:
                cur["bs"] += int(m.group(1))
                m = RE_BRETR.search(line)
                if m:
                    cur["br"] += int(m.group(1))
            cur = None
    out = {}
    for k, g in G.items():
        if not g["n"] and not g["st"]:
            continue
        o = {"n": g["n"], "uniq": len(g["ips"])}
        if g["rtt"]:
            r = sorted(g["rtt"])
            o["rtt50"] = round(r[len(r) // 2], 1)
            o["rtt90"] = round(r[int(len(r) * 0.9)], 1)
        if g["bs"] > 200000:
            o["retr"] = round(100.0 * g["br"] / g["bs"], 2)
        if g["st"]:
            o["st"] = g["st"]
        out[k] = o
    if dst:
        out["maxdst"] = max(dst.values())
    lq = {}
    for l in run(["ss", "-H", "-ltn"], 10).splitlines():
        p = l.split()
        if len(p) >= 4:
            port = split_addr(p[3])[1]
            if port in inb and p[1].isdigit() and p[2].isdigit():
                if port not in lq or int(p[1]) > lq[port][0]:
                    lq[port] = [int(p[1]), int(p[2])]
    if lq:
        out["lq"] = lq
    return out


def classify(e):
    if isinstance(e, socket.timeout):
        return "timeout"
    if isinstance(e, ConnectionRefusedError):
        return "refused"
    if isinstance(e, (ConnectionResetError, BrokenPipeError)):
        return "reset"
    if isinstance(e, EOFError) or isinstance(e, ssl.SSLEOFError):
        return "eof"
    if isinstance(e, ssl.SSLError):
        return "tls"
    if isinstance(e, socket.gaierror):
        return "dns"
    if isinstance(e, OSError):
        if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
            return "unreach"
        if e.errno == errno.EADDRNOTAVAIL:
            return "noport"
        return "os%d" % (e.errno or 0)
    return type(e).__name__


def probe_tcp(host, port, attempts=3, timeout=5.0):
    times, errs = [], {}
    for _ in range(attempts):
        t = time.time()
        try:
            s = socket.create_connection((host, port), timeout=timeout)
            times.append(ms_since(t))
            s.close()
        except Exception as e:
            k = "connect:" + classify(e)
            errs[k] = errs.get(k, 0) + 1
        time.sleep(0.2)
    r = {"n": attempts, "ok": len(times)}
    if times:
        r["ms"] = round(statistics.median(times), 1)
        r["max"] = round(max(times), 1)
    if errs:
        r["err"] = errs
    return r


def probe_stream(host, port, tls=False, sni=None, path=None, host_hdr=None,
                 max_bytes=262144, timeout=8.0, total=25.0, need_2xx=False):
    r = {"n": 1, "ok": 0}
    t0 = time.time()
    s = None
    stage = "connect"
    got = 0
    try:
        s = socket.create_connection((host, port), timeout=min(timeout, 6.0))
        r["ms"] = r["max"] = ms_since(t0)
        s.settimeout(timeout)
        if tls:
            stage = "tls"
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            t1 = time.time()
            name = sni or (None if is_ip(host) else host)
            s = ctx.wrap_socket(s, server_hostname=name)
            r["tls_ms"] = ms_since(t1)
        if path:
            stage = "send"
            req = ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\n"
                   "Accept: */*\r\nConnection: close\r\n\r\n" % (path, host_hdr or host))
            t2 = time.time()
            s.sendall(req.encode())
            stage = "recv"
            first = last = None
            gap = 0.0
            while got < max_bytes:
                if time.time() - t0 > total:
                    r["slow"] = 1
                    break
                chunk = s.recv(65536)
                now = time.time()
                if not chunk:
                    break
                if first is None:
                    first = now
                    r["ttfb_ms"] = round((now - t2) * 1000, 1)
                    m = re.match(rb"HTTP/\d\.\d (\d{3})", chunk)
                    if m:
                        r["code"] = int(m.group(1))
                else:
                    gap = max(gap, now - last)
                last = now
                got += len(chunk)
            if got == 0:
                raise EOFError()
            r["bytes"] = got
            r["gap_ms"] = round(gap * 1000)
            if got >= 200000:
                r["mbps"] = round(got * 8 / 1e6 / max(last - first, 0.001), 2)
            if need_2xx and not 200 <= r.get("code", 0) < 400:
                r["err"] = {"http%s" % r.get("code", 0): 1}
                return r
        r["ok"] = 1
    except Exception as e:
        r["err"] = {stage + ":" + classify(e): 1}
        if stage == "recv":
            r["bytes"] = got
    finally:
        try:
            if s:
                s.close()
        except Exception:
            pass
        r["total_ms"] = ms_since(t0)
    return r


def probe_curl(url, proxy=None, timeout=25):
    fmt = "%{http_code} %{time_connect} %{time_starttransfer} %{time_total} %{size_download}"
    cmd = ["curl", "-s", "-o", "/dev/null", "-w", fmt, "--max-time", str(timeout)]
    if proxy:
        cmd += ["-x", proxy]
    cmd.append(url)
    r = {"n": 1, "ok": 0}
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=timeout + 5, universal_newlines=True)
    except Exception as e:
        r["err"] = {"curl:" + type(e).__name__: 1}
        return r
    f = p.stdout.split()
    if len(f) == 5:
        r["code"] = int(f[0])
        r["ms"] = r["max"] = round(float(f[1]) * 1000, 1)
        r["ttfb_ms"] = round(float(f[2]) * 1000, 1)
        r["total_ms"] = round(float(f[3]) * 1000, 1)
        r["bytes"] = int(float(f[4]))
        dl = float(f[3]) - float(f[2])
        if r["bytes"] >= 200000 and dl > 0.02:
            r["mbps"] = round(r["bytes"] * 8 / 1e6 / dl, 2)
    if p.returncode == 0 and 200 <= r.get("code", 0) < 400:
        r["ok"] = 1
    else:
        stage = "recv" if r.get("bytes") else "connect"
        r["err"] = {"%s:curl%d" % (stage, p.returncode): 1}
    return r


def run_probe(t):
    typ = t.get("type", "tcp")
    host, port = t.get("host", ""), int(t.get("port", 0) or 0)
    try:
        if typ == "tcp":
            r = probe_tcp(host, port, int(t.get("attempts", 3)), float(t.get("timeout", 5)))
        elif typ == "tls":
            port = port or 443
            r = probe_stream(host, port, tls=True, sni=t.get("sni") or None,
                             path=t.get("http_get") or None,
                             host_hdr=t.get("sni") or host,
                             max_bytes=int(t.get("max_bytes", 262144)))
        elif typ == "http":
            u = urlparse(t["url"])
            is_tls = u.scheme == "https"
            host, port = u.hostname, u.port or (443 if is_tls else 80)
            path = (u.path or "/") + ("?" + u.query if u.query else "")
            r = probe_stream(host, port, tls=is_tls, sni=None, path=path, host_hdr=u.netloc,
                             max_bytes=int(t.get("max_bytes", 8000000)), need_2xx=True)
        elif typ == "curl":
            u = urlparse(t["url"])
            host, port = u.hostname, u.port or 443
            r = probe_curl(t["url"], t.get("proxy"))
        else:
            r = {"n": 1, "ok": 0, "err": {"badtype": 1}}
    except Exception as e:
        r = {"n": 1, "ok": 0, "err": {"probe:" + type(e).__name__: 1}}
    r.update({"type": typ, "host": host, "port": port, "ctl": 1 if t.get("ctl") else 0})
    return r


def ping(host, pmtu=False):
    out = run(["ping", "-n", "-q", "-c", "5", "-i", "0.2", "-W", "2", host], 20)
    r = {}
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received.*?([\d.]+)% packet loss",
                  out, re.S)
    if not m:
        return {"loss": 100.0, "noout": 1}
    r["loss"] = float(m.group(3))
    m = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms", out)
    if m:
        r["avg"] = float(m.group(2))
        r["mdev"] = float(m.group(4))
    if pmtu and r["loss"] < 100:
        o = run(["ping", "-n", "-q", "-c", "2", "-W", "2", "-M", "do", "-s", "1472", host], 10)
        m = re.search(r"(\d+) (?:packets )?received", o)
        r["pmtu1500"] = bool(m and int(m.group(1)) > 0)
    return r


def nameservers():
    for p in ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"):
        ns = [l.split()[1] for l in read(p).splitlines()
              if l.startswith("nameserver") and len(l.split()) > 1 and "%" not in l]
        if ns:
            return ns[:3]
    return []


def dns_probe(server, name, timeout=3.0):
    q = struct.pack("!HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p)
    q += b"\0" + struct.pack("!HH", 1, 1)
    s = socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t = time.time()
    try:
        s.sendto(q, (server, 53))
        data, _ = s.recvfrom(1024)
        return {"ms": ms_since(t), "rcode": data[3] & 0xF}
    except socket.timeout:
        return {"err": "timeout"}
    except Exception as e:
        return {"err": classify(e)}
    finally:
        s.close()


def sntp_offset(server, timeout=3.0):
    try:
        addr = socket.getaddrinfo(server, 123, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        t1 = time.time()
        s.sendto(b"\x1b" + 47 * b"\0", addr)
        data, _ = s.recvfrom(48)
        t4 = time.time()
        s.close()
        sec, frac = struct.unpack("!II", data[40:48])
        if sec == 0:
            return None
        return round(sec - 2208988800 + frac / 2.0 ** 32 - (t1 + t4) / 2, 3)
    except Exception:
        return None


def time_check(servers):
    r = {}
    for srv in servers:
        off = sntp_offset(srv)
        if off is not None:
            r["offset"] = off
            break
    v = run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], 5).strip()
    if v in ("yes", "no"):
        r["ntp_sync"] = v == "yes"
    return r


class BlobHandler(BaseHTTPRequestHandler):
    allow = set()
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_GET(self):
        ip = self.client_address[0].replace("::ffff:", "")
        if ip not in self.allow:
            self.send_error(403)
            return
        try:
            n = int(parse_qs(urlparse(self.path).query).get("bytes", ["1000000"])[0])
        except ValueError:
            n = 1000000
        n = max(1, min(n, 8000000))
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(n))
        self.send_header("Connection", "close")
        self.end_headers()
        chunk = os.urandom(65536)
        try:
            while n > 0:
                self.wfile.write(chunk[:n])
                n -= len(chunk[:n])
        except Exception:
            pass
        self.close_connection = True


def start_blob(cfg):
    port = int(cfg.get("blob_port") or 0)
    if not port:
        return
    BlobHandler.allow = set(cfg.get("blob_allow") or []) | set(cfg["peers"])
    try:
        srv = ThreadingHTTPServer(("0.0.0.0", port), BlobHandler)
    except OSError as e:
        print("! blob-сервер :%d не поднялся: %s" % (port, e), file=sys.stderr)
        return
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print("blob-сервер слушает :%d для %s" % (port, ", ".join(sorted(BlobHandler.allow)) or "никого"),
          file=sys.stderr)


class State:
    prev = None
    prev_ts = None


def delta(cur, prev):
    out = {}
    for k, v in cur.items():
        d = v - prev.get(k, v)
        if d > 0:
            out[k] = d
    return out


def sample(cfg, st, pool, n, force=False):
    ts = time.time()
    s = {"ts": round(ts, 1), "node": cfg["name"], "role": cfg["role"]}
    slow = force or n % max(1, int(cfg["slow_every"])) == 0

    pf = {t["name"]: pool.submit(run_probe, t) for t in cfg["targets"]
          if force or n % max(1, int(t.get("every", 1))) == 0}
    gf = {h: pool.submit(ping, h, slow) for h in cfg["ping"]}
    df = {ns: pool.submit(dns_probe, ns, cfg["dns_name"]) for ns in nameservers()}
    tf = pool.submit(time_check, cfg["ntp_servers"]) if slow else None

    iface = cfg.get("iface") or default_iface()
    snmp = parse_snmp()
    ct_gauge, ct_cnt = conntrack()
    xinfo, xticks = proc_info(set(cfg["proc_names"]))
    raw = {"cpu": cpu_times(),
           "tcp": {k: snmp[k] for k in TCP_KEYS if k in snmp},
           "softnet": softnet(), "nic": netdev(iface), "ct": ct_cnt, "xticks": xticks}

    if st.prev:
        dt = max(ts - st.prev_ts, 0.001)
        s["dt"] = round(dt, 1)
        d = [max(0, b - a) for a, b in zip(st.prev["cpu"], raw["cpu"])]
        tot = float(sum(d)) or 1.0
        pc = lambda x: round(100.0 * x / tot, 1)
        s["cpu"] = {"user": pc(d[0] + d[1]), "sys": pc(d[2]), "idle": pc(d[3]),
                    "iow": pc(d[4]), "irq": pc(d[5] + d[6]), "steal": pc(d[7])}
        s["tcp"] = {k.split(".")[0].replace("TcpExt", "").replace("Tcp", "") + k.split(".")[1]: v
                    for k, v in delta(raw["tcp"], st.prev["tcp"]).items()}
        s["softnet"] = delta(raw["softnet"], st.prev["softnet"])
        nd = delta(raw["nic"], st.prev["nic"])
        nd["if"] = iface
        nd["rx_mbps"] = round(nd.get("rx_bytes", 0) * 8 / 1e6 / dt, 2)
        nd["tx_mbps"] = round(nd.get("tx_bytes", 0) * 8 / 1e6 / dt, 2)
        s["nic"] = nd
        ctd = delta(raw["ct"], st.prev["ct"])
        if ctd:
            s["ct_d"] = ctd
        if xticks is not None and st.prev.get("xticks") is not None and xticks >= st.prev["xticks"]:
            xinfo["cpu"] = round(100.0 * (xticks - st.prev["xticks"]) / os.sysconf("SC_CLK_TCK") / dt, 1)
        kl = klog(st.prev_ts)
        if kl:
            s["klog"] = kl
    st.prev, st.prev_ts = raw, ts

    s["curr_estab"] = snmp.get("Tcp.CurrEstab", 0)
    try:
        la = os.getloadavg()
        s["load"] = round(la[0], 2)
    except OSError:
        pass
    s["ncpu"] = os.cpu_count() or 1
    s["mem"] = meminfo()
    p = psi()
    if p:
        s["psi"] = p
    if ct_gauge:
        s["ct"] = ct_gauge
    s["sockstat"] = sockstat()
    fn = read("/proc/sys/fs/file-nr").split()
    if len(fn) == 3:
        s["files"] = {"used": int(fn[0]), "max": int(fn[2])}
    s["xray"] = xinfo
    s["disk"] = disk()
    try:
        s["ss"] = ss_stats(cfg)
    except Exception as e:
        s["ss"] = {"err": type(e).__name__}

    def res(f, default):
        try:
            return f.result(timeout=50)
        except Exception:
            return default

    if pf:
        s["probes"] = {k: res(f, {"n": 1, "ok": 0, "err": {"probe:hung": 1}}) for k, f in pf.items()}
    if gf:
        s["ping"] = {k: res(f, {"loss": 100.0, "noout": 1}) for k, f in gf.items()}
    if df:
        s["dns"] = {k: res(f, {"err": "hung"}) for k, f in df.items()}
    if tf:
        t = res(tf, {})
        if t:
            s["time"] = t
    return s


def cleanup(cfg):
    limit = time.time() - float(cfg["retention_days"]) * 86400
    for f in glob.glob(os.path.join(cfg["data_dir"], "samples-*.jsonl")):
        try:
            if os.path.getmtime(f) < limit:
                os.remove(f)
        except OSError:
            pass


def collect(cfg, duration=0, interval=None, memory=False, force=False, verbose=False):
    interval = float(interval or cfg["interval"])
    if not memory:
        os.makedirs(cfg["data_dir"], exist_ok=True)
    start_blob(cfg)
    st, pool, out = State(), ThreadPoolExecutor(max_workers=16), []
    t_end = time.time() + duration if duration else None
    n = 0
    try:
        while True:
            t0 = time.time()
            s = sample(cfg, st, pool, n, force)
            if memory:
                out.append(s)
            else:
                path = os.path.join(cfg["data_dir"], time.strftime("samples-%Y-%m-%d.jsonl"))
                with open(path, "a") as f:
                    f.write(json.dumps(s, separators=(",", ":")) + "\n")
                if n % 60 == 0:
                    cleanup(cfg)
            if verbose:
                bad = [k for k, r in (s.get("probes") or {}).items() if r.get("ok", 0) < r.get("n", 1)]
                print("%s  сэмпл %d  пробы: %d, с ошибками: %s" % (
                    time.strftime("%H:%M:%S"), n + 1, len(s.get("probes") or {}),
                    ", ".join(bad) or "нет"), file=sys.stderr)
            n += 1
            if t_end and time.time() + interval > t_end + 1:
                break
            time.sleep(max(0.5, interval - (time.time() - t0)))
    except KeyboardInterrupt:
        pass
    pool.shutdown(wait=False)
    return out


def load_samples(cfg, since):
    t_min = time.time() - since
    out = []
    for f in sorted(glob.glob(os.path.join(cfg["data_dir"], "samples-*.jsonl"))):
        if os.path.getmtime(f) < t_min - 86400:
            continue
        with open(f) as fh:
            for line in fh:
                try:
                    s = json.loads(line)
                except ValueError:
                    continue
                if s.get("ts", 0) >= t_min:
                    out.append(s)
    out.sort(key=lambda s: s["ts"])
    return out


def get(d, *path):
    for k in path:
        if not isinstance(d, dict) or k not in d:
            return None
        d = d[k]
    return d


def ser(S, *path):
    return [v for v in (get(s, *path) for s in S) if isinstance(v, (int, float)) and not isinstance(v, bool)]


def tot(S, *path):
    return sum(ser(S, *path))


def P(vals, p):
    v = sorted(vals)
    if not v:
        return None
    k = (len(v) - 1) * p / 100.0
    f = int(k)
    c = min(f + 1, len(v) - 1)
    return v[f] + (v[c] - v[f]) * (k - f)


def fm(v, nd=1):
    return "-" if v is None else ("%.*f" % (nd, v))


def ratio(a, b):
    return 100.0 * a / b if b else None


def agg_probes(S):
    A = {}
    for s in S:
        for name, r in (s.get("probes") or {}).items():
            a = A.setdefault(name, {"n": 0, "ok": 0, "cyc": 0, "slowsyn": 0, "ms": [], "tls": [],
                                    "ttfb": [], "mbps": [], "err": {}, "stall": [], "meta": r})
            a["n"] += r.get("n", 0)
            a["ok"] += r.get("ok", 0)
            a["cyc"] += 1
            if r.get("max", 0) >= 900:
                a["slowsyn"] += 1
            for src, dst in (("ms", "ms"), ("tls_ms", "tls"), ("ttfb_ms", "ttfb"), ("mbps", "mbps")):
                if r.get(src) is not None:
                    a[dst].append(r[src])
            for k, v in (r.get("err") or {}).items():
                a["err"][k] = a["err"].get(k, 0) + v
                if k.startswith("recv:"):
                    a["stall"].append(r.get("bytes", 0))
    for a in A.values():
        a["fail"] = ratio(a["n"] - a["ok"], a["n"])
    return A


def refused(a):
    e = sum(a["err"].values())
    cfg_err = sum(v for k, v in a["err"].items() if k == "connect:refused" or k.startswith("http"))
    return e > 0 and cfg_err >= 0.8 * e


def errs_str(err, limit=3):
    items = sorted(err.items(), key=lambda kv: -kv[1])[:limit]
    return ", ".join("%s×%d" % kv for kv in items)


def tcp_ratio(S, num, den):
    return ratio(tot(S, "tcp", num), sum(tot(S, "tcp", d) for d in den))


def key_metrics(S):
    A = agg_probes(S)
    vpn = [a for a in A.values() if not a["meta"].get("ctl")]
    ctl = [a for a in A.values() if a["meta"].get("ctl")]
    f = lambda L: ratio(sum(a["n"] - a["ok"] for a in L), sum(a["n"] for a in L))
    return {
        "vpn_fail": f(vpn), "ctl_fail": f(ctl),
        "conn_p95": P([x for a in vpn for x in a["ms"]], 95),
        "tcp_retr": tcp_ratio(S, "RetransSegs", ["OutSegs"]),
        "clients": P(ser(S, "ss", "clients", "uniq"), 50),
        "cl_retr": P(ser(S, "ss", "clients", "retr"), 50),
        "peer_retr": P(ser(S, "ss", "peer", "retr"), 50),
        "mbps": P([a + b for a, b in zip(ser(S, "nic", "rx_mbps"), ser(S, "nic", "tx_mbps"))], 50),
        "steal": P(ser(S, "cpu", "steal"), 95),
    }


KM_COLS = [("vpn_fail", "проб.отк%", 1), ("ctl_fail", "контр.отк%", 1), ("conn_p95", "conn p95", 0),
           ("tcp_retr", "TCPретр%", 2), ("clients", "клиентов", 0), ("cl_retr", "кл.ретр%", 2),
           ("peer_retr", "пир.ретр%", 2), ("mbps", "Мбит/с", 1), ("steal", "steal%", 1)]


def analyze(S, cfg):
    F = []
    add = lambda sev, cat, text: F.append((sev, cat, text))
    role = S[-1].get("role", cfg.get("role", "ru"))
    ncpu = S[-1].get("ncpu", 1)

    A = agg_probes(S)
    WARN, CRIT = 2.0, 10.0
    hosts = {}
    for name, a in A.items():
        hosts.setdefault(a["meta"].get("host") or name, []).append((name, a))
    for h, items in hosts.items():
        vpn = [(n, a) for n, a in items if not a["meta"].get("ctl") and a["n"]]
        same = [a["fail"] for n, a in items if a["meta"].get("ctl") and a["n"] and not refused(a)]
        other = [a["fail"] for n, a in A.items()
                 if a["meta"].get("ctl") and a["meta"].get("host") != h and a["n"]]
        if not vpn:
            continue
        worst = max(a["fail"] for n, a in vpn)
        lst = ", ".join("%s %.1f%% [%s]" % (n, a["fail"], errs_str(a["err"]) or "ok") for n, a in vpn)
        if worst >= WARN:
            sev = 2 if worst >= CRIT else 1
            if other and min(other) >= WARN:
                add(sev, "net", "%s: отказы проб (%s), но и ВСЕ контрольные хосты отказывают (мин. %.1f%%) "
                    "→ дело не в этом адресе, а в аплинке самой ноды / у её хостера." % (h, lst, min(other)))
            elif same and max(same) >= WARN:
                add(sev, "net", "%s: отказы и на VPN-портах (%s), и на контрольном порту того же хоста (%.1f%%), "
                    "при этом сторонние контрольные хосты живы → деградирует вся пара адресов «эта нода ↔ %s»: "
                    "фильтрация по IP/подсети на трассе (ТСПУ) или сеть хостера на той стороне. "
                    "Смена порта/протокола не поможет — только смена IP или маршрута." % (h, lst, max(same), h))
            elif same:
                add(sev, "net", "%s: VPN-порты отказывают (%s), а контрольный порт того же хоста в порядке (%.1f%%) "
                    "→ режут именно порт/протокол (DPI), а не IP целиком. Пробуй другой порт/транспорт/SNI "
                    "на том же сервере." % (h, lst, max(same)))
            elif h not in cfg["peers"]:
                add(sev, "net", "%s: отказы проб (%s) — нода плохо достаёт до этого внешнего ресурса "
                    "(её IP там режут/банят либо проблемы аплинка)." % (h, lst))
            else:
                add(sev, "net", "%s: отказы проб (%s). Рабочего контрольного порта на этом хосте нет — "
                    "нельзя отличить блок по IP от блока по порту (подними blob_port на той ноде)." % (h, lst))
        for n, a in vpn:
            slow = ratio(a["slowsyn"], a["cyc"])
            if a["fail"] < WARN and slow is not None and slow >= 3:
                add(1, "net", "%s: %.1f%% циклов установка TCP дольше 0.9 с — теряются SYN "
                    "(ранний признак деградации трассы)." % (n, slow))
            tls_err = sum(v for k, v in a["err"].items() if k.startswith("tls:"))
            if a["n"] and 100.0 * tls_err / a["n"] >= WARN:
                add(2, "net", "%s: TCP устанавливается, но TLS-рукопожатие рвётся/зависает в %.1f%% случаев "
                    "→ DPI реагирует на ClientHello (SNI/отпечаток). Смени SNI/dest у Reality."
                    % (n, 100.0 * tls_err / a["n"]))
    for name, a in A.items():
        if len(a["stall"]) >= 2 and a["n"] and 100.0 * len(a["stall"]) / a["n"] >= WARN:
            med = statistics.median(a["stall"])
            share = 100.0 * len(a["stall"]) / a["n"]
            third = a["meta"].get("ctl") and a["meta"].get("host") not in cfg["peers"]
            if 8000 <= med <= 40000:
                add(2, "net", "%s: поток замирает после ~%.0f КБ в %.0f%% загрузок — типичная «заморозка "
                    "после 16 КБ» от ТСПУ для зарубежных хостингов. Рукопожатие при этом проходит, "
                    "в логах xray пусто.%s" % (name, med / 1024.0, share,
                    " Это сторонний адрес — значит, режут не ваш IP, а подсети хостинга целиком."
                    if third else ""))
            else:
                add(2, "net", "%s: поток обрывается/замирает посреди передачи в %.0f%% загрузок "
                    "(медиана — после %.0f КБ)." % (name, share, med / 1024.0))
        if a["meta"].get("ctl") and a["n"] and a["fail"] >= WARN:
            h = a["meta"].get("host")
            vpn_ok = any(b["fail"] < WARN for b in A.values()
                         if not b["meta"].get("ctl") and b["meta"].get("host") == h and b["n"])
            if h not in cfg["peers"] and len(a["stall"]) >= 2:
                pass
            elif h not in cfg["peers"]:
                add(1, "net", "контрольная цель %s (%s) сама отказывает %.1f%% [%s] — учитывай при сравнении."
                    % (name, h, a["fail"], errs_str(a["err"])))
            elif refused(a):
                add(1, "net", "%s: контрольный порт не работает [%s] — на той ноде не запущен vpn-doctor с "
                    "blob_port, указан не тот порт, либо IP этой ноды нет в blob_allow/peers (403)."
                    % (name, errs_str(a["err"])))
            elif a["fail"] >= 99 and vpn_ok:
                add(1, "net", "%s: контрольный порт недоступен всегда, а VPN-порты живы — похоже, он не открыт "
                    "в фаерволе той ноды для этого IP." % name)
        sp = P(a["mbps"], 50)
        if sp is not None and sp < 5 and len(a["mbps"]) >= 2:
            add(1, "net", "%s: медианная скорость загрузки всего %.1f Мбит/с." % (name, sp))

    for h in sorted({k for s in S for k in (s.get("ping") or {})}):
        loss = ser(S, "ping", h, "loss")
        if not loss:
            continue
        avg = sum(loss) / len(loss)
        if avg >= 99:
            continue
        if avg >= 2:
            add(2 if avg >= 10 else 1, "net", "ping %s: потери в среднем %.1f%% (макс. %.0f%%)."
                % (h, avg, max(loss)))
        pm = [get(s, "ping", h, "pmtu1500") for s in S if get(s, "ping", h, "pmtu1500") is not None]
        if pm and pm.count(False) > len(pm) / 2:
            add(1, "net", "до %s не проходит пакет 1500 байт с DF (PMTU < 1500) — возможны зависания после "
                "рукопожатия. Включи net.ipv4.tcp_mtu_probing=1 или MSS clamp." % h)

    for grp, title, w, c in (("clients", "клиенты → эта нода", 5, 10), ("peer", "эта нода ↔ соседняя нода", 2, 5)):
        r = P(ser(S, "ss", grp, "retr"), 50)
        if r is not None and r >= w:
            add(2 if r >= c else 1, "net", "плечо «%s»: ретрансмиты %.1f%% байт (медиана) — потери на этом участке."
                % (title, r))
    est = P(ser(S, "ss", "clients", "n"), 50) or 0
    synr = P(ser(S, "ss", "clients", "st", "SYN-RECV"), 50) or 0
    if synr >= 50 and synr >= 0.2 * max(est, 1):
        add(1, "net", "много полуоткрытых входящих (SYN-RECV ~%.0f при %.0f установленных): клиенты не "
            "завершают рукопожатие — их пакеты или наши SYN-ACK пропадают на пути (блокировка IP ноды "
            "со стороны операторов) либо идёт скан/SYN-флуд." % (synr, est))
    syns = P(ser(S, "ss", "peer", "st", "SYN-SENT"), 95) or 0
    if syns >= 5:
        add(2, "net", "висят исходящие SYN-SENT к соседней ноде (p95=%.0f) — она не отвечает на часть SYN." % syns)
    eph = read("/proc/sys/net/ipv4/ip_local_port_range").split()
    md = max(ser(S, "ss", "maxdst") or [0])
    if len(eph) == 2 and md:
        width = int(eph[1]) - int(eph[0])
        if md >= 0.6 * width:
            add(2 if md >= 0.85 * width else 1, "sys", "до %d соединений на один адрес:порт при %d эфемерных "
                "портах — близко к исчерпанию. Расширь ip_local_port_range, включи tcp_tw_reuse=1, "
                "используй mux или несколько IP/портов выхода." % (md, width))

    r = tcp_ratio(S, "RetransSegs", ["OutSegs"])
    if r is not None and r >= 3:
        add(2 if r >= 8 else 1, "net", "ретрансмиты TCP по ноде в целом %.1f%% сегментов "
            "(норма для ноды с мобильными клиентами — до 2–3%%)." % r)
    r = tcp_ratio(S, "AbortOnTimeout", ["ActiveOpens", "PassiveOpens"])
    if r is not None and r >= 5:
        add(1, "net", "%.1f%% соединений умирают по таймауту без RST (TCPAbortOnTimeout) — пакеты молча "
            "пропадают на трассе, так выглядит блэкхол/фильтрация." % r)
    r = tcp_ratio(S, "AttemptFails", ["ActiveOpens"])
    lim = 3 if role == "ru" else 30
    if r is not None and r >= lim and tot(S, "tcp", "ActiveOpens") > 100:
        add(2 if r >= lim * 3 else 1, "net", "%.1f%% исходящих TCP-соединений не устанавливаются (AttemptFails)%s."
            % (r, " — на RU-ноде это в основном соединения к EXIT" if role == "ru" else ""))
    lo = tot(S, "tcp", "ListenOverflows") + tot(S, "tcp", "ListenDrops")
    if lo > 0:
        add(2 if lo > 100 else 1, "sys", "переполнялась очередь accept (%d дропов): xray не успевает принимать "
            "соединения. Подними net.core.somaxconn, проверь CPU." % lo)
    sq = tot(S, "tcp", "TCPReqQFullDrop") + tot(S, "tcp", "TCPReqQFullDoCookies") + tot(S, "tcp", "SyncookiesSent")
    if sq > 0:
        add(1, "sys", "переполнялась SYN-очередь (%d событий): SYN-флуд/сканеры или мал tcp_max_syn_backlog." % sq)
    mp = tot(S, "tcp", "TCPMemoryPressures") + tot(S, "tcp", "TCPAbortOnMemory")
    if mp > 0:
        add(2, "sys", "ядро упиралось в лимит памяти TCP (%d событий) — увеличь net.ipv4.tcp_mem / RAM." % mp)
    ud = tot(S, "tcp", "UdpRcvbufErrors") + tot(S, "tcp", "UdpSndbufErrors")
    if ud > 100:
        add(1, "sys", "UDP-буферы переполнялись (%d дропов) — подними rmem_max/wmem_max." % ud)

    v = P(ser(S, "cpu", "steal"), 95)
    if v is not None and v >= 10:
        add(2 if v >= 25 else 1, "sys", "CPU steal p95 = %.0f%% — хостер переподписал железо («шумные соседи»). "
            "Тюнингом не лечится: другой тариф (dedicated vCPU) или хостер." % v)
    busy = [100 - x for x in ser(S, "cpu", "idle")]
    v = P(busy, 95)
    if v is not None and v >= 85:
        add(2 if v >= 95 else 1, "sys", "CPU занят на %.0f%% (p95) — нода упирается в процессор." % v)
    v = P(ser(S, "cpu", "irq"), 95)
    if v is not None and v >= 25:
        add(1, "sys", "softirq/irq p95 = %.0f%% CPU — сеть упирается в одно ядро (проверь multiqueue/RPS)." % v)
    v = P(ser(S, "xray", "cpu"), 95)
    if v is not None and v >= 80 * ncpu:
        add(1, "sys", "xray ест %.0f%% CPU (p95) при %d ядрах — мало ядер под текущую нагрузку." % (v, ncpu))
    v = P(ser(S, "mem", "avail_pct"), 5)
    if v is not None and v < 10:
        add(2 if v < 5 else 1, "sys", "свободной памяти всего %.0f%% (p5)." % v)
    v = max(ser(S, "mem", "swap_used_mb") or [0])
    if v > 200:
        add(1, "sys", "используется swap (до %d МБ) — для прокси-ноды это лаги." % v)
    ctr = [100.0 * s["ct"]["count"] / s["ct"]["max"] for s in S if get(s, "ct", "max")]
    if ctr and max(ctr) >= 80:
        add(2 if max(ctr) >= 95 else 1, "sys", "таблица conntrack заполнена до %.0f%% — при переполнении новые "
            "соединения молча дропаются. Подними nf_conntrack_max." % max(ctr))
    v = sum(tot(S, "ct_d", k) for k in ("drop", "early_drop", "insert_failed"))
    if v > 0:
        add(2, "sys", "conntrack дропал пакеты/записи (%d) — таблица переполнялась." % v)
    v = tot(S, "softnet", "drop")
    if v > 0:
        add(2 if v > 1000 else 1, "sys", "ядро дропало входящие пакеты в softnet (%d) — не хватает CPU на сеть "
            "или мал netdev_max_backlog." % v)
    pk = tot(S, "nic", "rx_pkts") + tot(S, "nic", "tx_pkts")
    dr = sum(tot(S, "nic", k) for k in ("rx_drop", "tx_drop", "rx_errs", "tx_errs"))
    if pk and 100.0 * dr / pk >= 0.05:
        add(2 if 100.0 * dr / pk >= 1 else 1, "sys", "сетевой интерфейс: дропы/ошибки %.2f%% пакетов (%d шт.)."
            % (100.0 * dr / pk, dr))
    tm = [100.0 * s["sockstat"]["mem"] / s["sockstat"]["mem_pressure"] for s in S
          if get(s, "sockstat", "mem_pressure") and get(s, "sockstat", "mem") is not None]
    if tm and max(tm) >= 80:
        add(1, "sys", "память TCP-буферов доходит до %.0f%% порога pressure." % max(tm))
    fdr = [100.0 * s["xray"]["fds"] / s["xray"]["fd_limit"] for s in S
           if get(s, "xray", "fd_limit") and get(s, "xray", "fds")]
    if fdr and max(fdr) >= 70:
        add(2 if max(fdr) >= 90 else 1, "sys", "xray использует до %.0f%% лимита открытых файлов — подними "
            "LimitNOFILE / ulimits контейнера." % max(fdr))
    down = sum(1 for s in S if get(s, "xray", "running") is False)
    if down:
        add(2 if len(S) * 0.02 < down < len(S) else 1, "sys", "процесс xray не найден в %d из %d сэмплов%s." % (
            down, len(S), " (проверь proc_names в конфиге)" if down == len(S) else ""))
    starts = ser(S, "xray", "start")
    rest = sum(1 for a, b in zip(starts, starts[1:]) if a != b)
    if rest:
        add(1, "sys", "xray перезапускался %d раз(а) за период." % rest)
    v = max(ser(S, "disk", "root_pct") or [0])
    if v >= 90:
        add(2 if v >= 97 else 1, "sys", "диск / заполнен на %.0f%%." % v)
    v = max(ser(S, "disk", "inode_pct") or [0])
    if v >= 90:
        add(1, "sys", "inode на / заняты на %.0f%%." % v)
    offs = [abs(x) for x in ser(S, "time", "offset")]
    if offs and max(offs) >= 2:
        add(2 if max(offs) >= 25 else 1, "sys", "часы расходятся с NTP на %.1f с. Shadowsocks-2022 рвёт "
            "соединения при расхождении больше 30 с — включи синхронизацию времени." % max(offs))
    if any(get(s, "time", "ntp_sync") is False for s in S[-3:]):
        add(1, "sys", "NTP не синхронизирован (timedatectl) — включи systemd-timesyncd/chrony.")
    dn = [r for s in S for r in (s.get("dns") or {}).values()]
    if dn:
        bad = 100.0 * sum(1 for r in dn if "err" in r) / len(dn)
        p95 = P([r["ms"] for r in dn if "ms" in r], 95)
        if bad >= 2 or (p95 or 0) >= 300:
            add(2 if bad >= 10 else 1, "sys", "DNS-резолвер ноды: %.1f%% запросов без ответа, p95 = %s мс.%s"
                % (bad, fm(p95, 0), " На выходной ноде это и есть «долго коннектится» у всех."
                   if role == "exit" else ""))
    kl = {}
    for s in S:
        for k, v in (s.get("klog") or {}).items():
            kl[k] = kl.get(k, 0) + v
    for k, v in kl.items():
        add(2 if k in ("conntrack_full", "tcp_oom", "oom_kill") else 1, "sys",
            "в логе ядра: %s × %d." % (k, v))
    return F


def table(rows, header):
    w = [max(len(str(r[i])) for r in [header] + rows) for i in range(len(header))]
    line = lambda r: "  " + "  ".join(str(c).ljust(w[i]) for i, c in enumerate(r)).rstrip()
    return "\n".join([line(header), "  " + "  ".join("-" * x for x in w)] + [line(r) for r in rows])


def audit_lines(cfg):
    checks = [
        ("net.ipv4.tcp_congestion_control", lambda v: v == "bbr", "bbr", "держит скорость при потерях"),
        ("net.core.default_qdisc", lambda v: v in ("fq", "fq_codel", "cake"), "fq", ""),
        ("net.core.somaxconn", lambda v: int(v) >= 4096, "8192", "очередь accept"),
        ("net.ipv4.tcp_max_syn_backlog", lambda v: int(v) >= 4096, "8192", "очередь SYN"),
        ("net.ipv4.ip_local_port_range", lambda v: int(v.split()[1]) - int(v.split()[0]) >= 50000,
         "1024 65535", "важно для каскада: много соединений на один IP:порт"),
        ("net.ipv4.tcp_tw_reuse", lambda v: v == "1", "1", "переиспользование портов исходящих"),
        ("net.ipv4.tcp_mtu_probing", lambda v: int(v) >= 1, "1", "защита от PMTU-блэкхолов"),
        ("net.ipv4.tcp_slow_start_after_idle", lambda v: v == "0", "0", ""),
        ("net.ipv4.tcp_keepalive_time", lambda v: int(v) <= 900, "600", "быстрее убирать мёртвые соединения"),
        ("net.core.rmem_max", lambda v: int(v) >= 8388608, "16777216", ""),
        ("net.core.wmem_max", lambda v: int(v) >= 8388608, "16777216", ""),
        ("net.core.netdev_max_backlog", lambda v: int(v) >= 5000, "16384", ""),
        ("net.netfilter.nf_conntrack_max", lambda v: int(v) >= 262144, "1048576", "таблица conntrack"),
        ("fs.file-max", lambda v: int(v) >= 500000, "2097152", ""),
    ]
    rows, fix = [], []
    for key, ok, rec, note in checks:
        v = " ".join(read("/proc/sys/" + key.replace(".", "/")).split())
        if not v:
            continue
        try:
            good = ok(v)
        except Exception:
            good = True
        rows.append(("ok" if good else "!!", key, v, "" if good else "→ %s%s" % (rec, " (%s)" % note if note else "")))
        if not good:
            fix.append("%s = %s" % (key, rec))
    out = [table(rows, ("", "sysctl", "сейчас", "рекомендация"))]
    info, _ = proc_info(set(cfg["proc_names"]))
    if info.get("running"):
        lim = info.get("fd_limit")
        out.append("  %s  лимит файлов xray: %s (открыто %s)%s" % (
            "ok" if (lim or 10 ** 9) >= 65535 else "!!", lim or "unlimited", info.get("fds"),
            "" if (lim or 10 ** 9) >= 65535 else "  → LimitNOFILE=1048576 / ulimits в docker-compose"))
    else:
        out.append("  !!  процесс %s не найден" % "/".join(cfg["proc_names"]))
    if fix:
        out.append("\n  Применить (копируй блок целиком):\ncat >/etc/sysctl.d/99-vpn-doctor.conf <<'EOF'\n"
                   + "\n".join(fix) + "\nEOF\nsysctl --system")
    return "\n".join(out)


def render(S, cfg, with_audit=True):
    if len(S) < 2:
        return "Мало данных (%d сэмплов). Пусть сбор поработает хотя бы несколько минут." % len(S)
    L = []
    t0, t1 = S[0]["ts"], S[-1]["ts"]
    tf = lambda t: time.strftime("%d.%m %H:%M", time.localtime(t))
    L.append("=" * 78)
    L.append("vpn-doctor %s | нода %s (роль %s) | %s — %s | сэмплов: %d" % (
        VERSION, S[-1].get("node"), S[-1].get("role"), tf(t0), tf(t1), len(S)))
    L.append("=" * 78)

    F = sorted(analyze(S, cfg), key=lambda x: -x[0])
    L.append("\n[1] ВЫВОДЫ")
    tag = {2: "[КРИТ]", 1: "[ВНИМ]", 0: "[ ок ]"}
    for sev, cat, text in F:
        L.append("  %s %s" % (tag[sev], text))
    sysbad = any(s == 2 for s, c, _ in F if c == "sys")
    netbad = any(c == "net" for s, c, _ in F)
    if not F:
        L.append("  [ ок ] явных проблем за период не найдено.")
    if netbad and not sysbad:
        L.append("  ИТОГ: сам сервер здоров, деградирует сеть (трасса/фильтрация). Тюнинг сервера это не "
                 "исправит — см. пункты про IP/порт/плечи выше.")
    elif sysbad and not netbad:
        L.append("  ИТОГ: упирается сам сервер (ресурсы/настройки ядра) — см. пункты выше и раздел аудита.")
    elif sysbad and netbad:
        L.append("  ИТОГ: проблемы и на сервере, и на сети — сначала убери серверные, потом смотри сеть заново.")
    else:
        L.append("  ИТОГ: с точки зрения ноды всё чисто. Если жалобы идут прямо сейчас — проблема на плече "
                 "«клиент → RU-нода» у операторов (с сервера видно лишь косвенно: падение числа клиентов, "
                 "SYN-RECV, ретрансмиты клиентов), либо период слишком короткий.")

    A = agg_probes(S)
    if A:
        L.append("\n[2] АКТИВНЫЕ ПРОБЫ")
        rows = []
        for name, a in A.items():
            m = a["meta"]
            rows.append((name + (" (контр.)" if m.get("ctl") else ""), m.get("type", ""),
                         "%s:%s" % (m.get("host"), m.get("port")), a["n"], fm(a["fail"]),
                         fm(P(a["ms"], 50), 0), fm(P(a["ms"], 95), 0), fm(P(a["tls"], 50), 0),
                         fm(P(a["tls"], 95), 0), fm(P(a["mbps"], 50)), errs_str(a["err"]) or "-"))
        L.append(table(rows, ("цель", "тип", "адрес", "попыток", "отказ%", "conn50", "conn95",
                              "tls50", "tls95", "Мбит/с", "ошибки")))
    hosts = sorted({k for s in S for k in (s.get("ping") or {})})
    if hosts:
        rows = []
        for h in hosts:
            loss = ser(S, "ping", h, "loss")
            pm = [get(s, "ping", h, "pmtu1500") for s in S if get(s, "ping", h, "pmtu1500") is not None]
            rows.append((h, fm(sum(loss) / len(loss) if loss else None), fm(max(loss) if loss else None, 0),
                         fm(P(ser(S, "ping", h, "avg"), 50)), fm(P(ser(S, "ping", h, "avg"), 95)),
                         fm(P(ser(S, "ping", h, "mdev"), 50)),
                         "-" if not pm else ("да" if pm.count(True) >= len(pm) / 2.0 else "НЕТ")))
        L.append("")
        L.append(table(rows, ("ping", "потери% ср", "макс", "rtt50", "rtt95", "джиттер", "MTU1500")))

    rows = []
    for g, title in (("clients", "клиенты"), ("peer", "соседняя нода"), ("out", "прочее/интернет")):
        if ser(S, "ss", g, "n"):
            st = {}
            for s in S:
                for k, v in (get(s, "ss", g, "st") or {}).items():
                    st.setdefault(k, []).append(v)
            sts = ", ".join("%s~%.0f" % (k, P(v, 50)) for k, v in sorted(st.items())
                            if k in ("SYN-RECV", "SYN-SENT") and P(v, 50) >= 1) or "-"
            rows.append((title, fm(P(ser(S, "ss", g, "n"), 50), 0), fm(max(ser(S, "ss", g, "n")), 0),
                         fm(P(ser(S, "ss", g, "uniq"), 50), 0), fm(P(ser(S, "ss", g, "rtt50"), 50)),
                         fm(P(ser(S, "ss", g, "rtt90"), 50)), fm(P(ser(S, "ss", g, "retr"), 50), 2),
                         fm(P(ser(S, "ss", g, "retr"), 95), 2), sts))
    if rows:
        L.append("\n[3] ПЛЕЧИ (снимки ss -tin)")
        L.append(table(rows, ("плечо", "соед. p50", "макс", "уник.IP", "rtt50 мс", "rtt90 мс",
                              "ретр% p50", "ретр% p95", "полуоткрытые")))

    L.append("\n[4] СИСТЕМА")
    busy = [100 - x for x in ser(S, "cpu", "idle")]
    ctr = [100.0 * s["ct"]["count"] / s["ct"]["max"] for s in S if get(s, "ct", "max")]
    mbps = [a + b for a, b in zip(ser(S, "nic", "rx_mbps"), ser(S, "nic", "tx_mbps"))]
    rows = []
    for title, vals, nd in (
            ("CPU занято, %", busy, 0), ("CPU steal, %", ser(S, "cpu", "steal"), 1),
            ("CPU softirq+irq, %", ser(S, "cpu", "irq"), 1), ("load1", ser(S, "load"), 2),
            ("xray CPU, % ядра", ser(S, "xray", "cpu"), 0), ("xray RSS, МБ", ser(S, "xray", "rss_mb"), 0),
            ("xray открытых файлов", ser(S, "xray", "fds"), 0),
            ("память доступна, %", ser(S, "mem", "avail_pct"), 0),
            ("conntrack заполнен, %", ctr, 1), ("TCP установлено", ser(S, "curr_estab"), 0),
            ("трафик rx+tx, Мбит/с", mbps, 1)):
        if vals:
            rows.append((title, fm(P(vals, 50), nd), fm(P(vals, 95), nd), fm(max(vals), nd)))
    L.append(table(rows, ("метрика", "p50", "p95", "макс")))
    hrs = max((t1 - t0) / 3600.0, 0.01)
    rx, tx = tot(S, "nic", "rx_bytes") / 1e9, tot(S, "nic", "tx_bytes") / 1e9
    L.append("  трафик за период: rx %.1f ГБ, tx %.1f ГБ (~%.2f ТБ/мес в сумме при таком темпе)"
             % (rx, tx, (rx + tx) / hrs * 720 / 1000.0))
    L.append("  TCP за период: ретрансмиты %s%%, неуспешные исходящие %s%%, обрывы по таймауту %s%%, "
             "accept-дропы %d" % (
                 fm(tcp_ratio(S, "RetransSegs", ["OutSegs"]), 2),
                 fm(tcp_ratio(S, "AttemptFails", ["ActiveOpens"]), 1),
                 fm(tcp_ratio(S, "AbortOnTimeout", ["ActiveOpens", "PassiveOpens"]), 1),
                 tot(S, "tcp", "ListenOverflows") + tot(S, "tcp", "ListenDrops")))
    offs = ser(S, "time", "offset")
    if offs:
        L.append("  расхождение часов с NTP: %.3f с" % offs[-1])

    span = t1 - t0
    bucket = next((b for b in (300, 600, 1800, 3600, 7200, 14400, 21600, 43200, 86400)
                   if span / b <= 24), 86400)
    if span >= 2 * bucket:
        L.append("\n[5] ТАЙМЛАЙН (шаг %s)" % ("%d мин" % (bucket // 60) if bucket < 3600 else "%d ч" % (bucket // 3600)))
        rows = []
        b0 = int(t0 // bucket) * bucket
        while b0 <= t1:
            part = [s for s in S if b0 <= s["ts"] < b0 + bucket]
            if part:
                km = key_metrics(part)
                rows.append([tf(b0)] + [fm(km[k], nd) for k, _, nd in KM_COLS])
            b0 += bucket
        L.append(table(rows, ["время"] + [t for _, t, _ in KM_COLS]))

    if span >= 6 * 3600:
        w = min(86400.0, span / 3.0)
        a, b = key_metrics([s for s in S if s["ts"] < t0 + w]), key_metrics([s for s in S if s["ts"] > t1 - w])
        L.append("\n[6] БЫЛО → СТАЛО (первые и последние %.0f ч периода)" % (w / 3600.0))
        L.append(table([(t, fm(a[k], nd), fm(b[k], nd)) for k, t, nd in KM_COLS], ("метрика", "начало", "конец")))

    if with_audit:
        L.append("\n[7] АУДИТ НАСТРОЕК (текущее состояние этой машины)")
        L.append(audit_lines(cfg))
    return "\n".join(L)


def detect_ports(names):
    ports = set()
    for l in run(["ss", "-H", "-ltnp"], 10).splitlines():
        m = re.search(r'users:\(\("([^"]+)"', l)
        p = l.split()
        if m and m.group(1) in names and len(p) >= 4:
            host, port = split_addr(p[3])
            if not host.startswith("127.") and host != "::1" and port.isdigit():
                ports.add(int(port))
    return sorted(ports)


def cmd_init(a):
    if os.path.exists(a.config) and not a.force:
        sys.exit("конфиг %s уже есть (добавь --force, чтобы перезаписать)" % a.config)
    if not a.peer:
        sys.exit("нужен хотя бы один --peer <IP соседней ноды>")
    if a.reality_port and not a.sni:
        sys.exit("для --reality-port нужен --sni (serverName из настроек Reality)")
    cfg = copy.deepcopy(DEFAULTS)
    cfg.update({"name": a.name or socket.gethostname(), "role": a.role, "peers": a.peer})
    cfg["inbound_ports"] = detect_ports(set(cfg["proc_names"])) or [443]
    T = []
    if a.role == "ru":
        for i, p in enumerate(a.peer, 1):
            sfx = "" if len(a.peer) == 1 else "-%d" % i
            if a.reality_port:
                T.append({"name": "exit%s-reality" % sfx, "type": "tls", "host": p, "port": a.reality_port,
                          "sni": a.sni, "http_get": "/"})
            if a.ss_port:
                T.append({"name": "exit%s-ss" % sfx, "type": "tcp", "host": p, "port": a.ss_port})
            if a.blob_port:
                T.append({"name": "exit%s-blob" % sfx, "type": "http", "ctl": True, "every": 5,
                          "url": "http://%s:%d/blob?bytes=1000000" % (p, a.blob_port)})
        if not (a.reality_port or a.ss_port):
            print("! не заданы --reality-port/--ss-port: VPN-порты соседней ноды проверяться не будут")
        T += [{"name": "ctl-cloudflare", "type": "tls", "host": "1.1.1.1", "sni": "one.one.one.one", "ctl": True},
              {"name": "ctl-yandex", "type": "tls", "host": "ya.ru", "ctl": True},
              {"name": "ctl-hetzner", "type": "tls", "host": "hel1-speed.hetzner.com", "ctl": True,
               "http_get": "/100MB.bin", "max_bytes": 1000000, "every": 5}]
        cfg["ping"] = a.peer + ["1.1.1.1", "ya.ru"]
    else:
        T += [{"name": "inet-google", "type": "tls", "host": "www.google.com", "http_get": "/"},
              {"name": "inet-youtube", "type": "tls", "host": "www.youtube.com"},
              {"name": "inet-cloudflare", "type": "tls", "host": "1.1.1.1", "sni": "one.one.one.one"},
              {"name": "inet-1mb", "type": "http", "every": 5,
               "url": "https://speed.cloudflare.com/__down?bytes=1000000"}]
        cfg["blob_port"] = a.blob_port
        cfg["blob_allow"] = list(a.peer)
        cfg["ping"] = a.peer + ["1.1.1.1"]
    if a.socks:
        T += [{"name": "e2e-204", "type": "curl", "proxy": a.socks, "url": "https://www.gstatic.com/generate_204"},
              {"name": "e2e-1mb", "type": "curl", "proxy": a.socks, "every": 5,
               "url": "https://speed.cloudflare.com/__down?bytes=1000000"}]
    cfg["targets"] = T
    with open(a.config, "w") as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    print("конфиг записан: %s" % a.config)
    print("  входящие порты (автоопределение по xray): %s" % cfg["inbound_ports"])
    print("  проб: %d, ping: %s" % (len(T), ", ".join(cfg["ping"])))
    if a.role == "exit" and a.blob_port:
        print("  открой TCP %d только для RU-нод, например:" % a.blob_port)
        for p in a.peer:
            print("    ufw allow from %s to any port %d proto tcp" % (p, a.blob_port))


def cmd_quick(a):
    cfg = load_cfg(a.config)
    print("экспресс-проверка: 4 цикла по 15 с…", file=sys.stderr)
    S = collect(cfg, duration=60, interval=15, memory=True, force=True, verbose=True)
    print(render(S, cfg))


def cmd_collect(a):
    cfg = load_cfg(a.config)
    collect(cfg, duration=a.duration, interval=a.interval, verbose=a.verbose)


def cmd_report(a):
    cfg = load_cfg(a.config)
    S = load_samples(cfg, a.since)
    if a.node:
        S = [s for s in S if s.get("node") == a.node]
    text = render(S, cfg, with_audit=not a.no_audit)
    print(text)
    if a.out:
        with open(a.out, "w") as f:
            f.write(text + "\n")


def cmd_audit(a):
    print(audit_lines(load_cfg(a.config)))


def cmd_install(a):
    if os.geteuid() != 0:
        sys.exit("нужен root")
    if not os.path.exists(a.config):
        sys.exit("сначала сделай init (нет %s)" % a.config)
    src = os.path.abspath(__file__)
    if src != BIN_PATH:
        shutil.copyfile(src, BIN_PATH)
    os.chmod(BIN_PATH, 0o755)
    unit = ("[Unit]\nDescription=vpn-doctor collector\nAfter=network-online.target\n"
            "Wants=network-online.target\n\n[Service]\n"
            "ExecStart=/usr/bin/env python3 %s -c %s collect\nRestart=always\nRestartSec=10\n"
            "Nice=5\nMemoryMax=300M\n\n[Install]\nWantedBy=multi-user.target\n" % (BIN_PATH, a.config))
    with open(UNIT_PATH, "w") as f:
        f.write(unit)
    subprocess.call(["systemctl", "daemon-reload"])
    subprocess.call(["systemctl", "enable", "--now", "vpn-doctor"])
    subprocess.call(["systemctl", "restart", "vpn-doctor"])
    print("сервис запущен. Отчёт: vpn-doctor report --since 24h")


def cmd_uninstall(a):
    subprocess.call(["systemctl", "disable", "--now", "vpn-doctor"])
    for p in (UNIT_PATH, BIN_PATH):
        if os.path.exists(p):
            os.remove(p)
    subprocess.call(["systemctl", "daemon-reload"])
    print("удалено. Данные и конфиг оставлены: /var/lib/vpn-doctor, %s" % a.config)


def _on_term(signum, frame):
    raise KeyboardInterrupt()


def main():
    signal.signal(signal.SIGTERM, _on_term)
    ap = argparse.ArgumentParser(prog="vpn-doctor", description="Диагностика VPN-нод (Xray/Remnawave, каскад).")
    ap.add_argument("-c", "--config", default=CFG_PATH)
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("init", help="создать конфиг")
    p.add_argument("--role", choices=["ru", "exit"], required=True)
    p.add_argument("--peer", action="append", default=[], help="IP соседней ноды (можно несколько раз)")
    p.add_argument("--reality-port", type=int, default=0, help="порт VLESS+Reality на EXIT (для роли ru)")
    p.add_argument("--sni", default="", help="serverName Reality")
    p.add_argument("--ss-port", type=int, default=0, help="порт Shadowsocks на EXIT (для роли ru)")
    p.add_argument("--blob-port", type=int, default=8099, help="контрольный порт для теста потока, 0 = выкл")
    p.add_argument("--socks", default="", help="локальный прокси сквозь каскад, напр. socks5h://127.0.0.1:10808")
    p.add_argument("--name", default="")
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("quick", help="экспресс-проверка ~1 мин с отчётом")
    p.set_defaults(fn=cmd_quick)

    p = sub.add_parser("collect", help="сбор в data_dir (так работает сервис)")
    p.add_argument("--duration", type=parse_duration, default=0, help="напр. 30m, 24h; 0 = бесконечно")
    p.add_argument("--interval", type=float, default=None)
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(fn=cmd_collect)

    p = sub.add_parser("report", help="отчёт с выводами")
    p.add_argument("--since", type=parse_duration, default=86400, help="за какой период, напр. 6h, 24h, 14d")
    p.add_argument("--node", default="", help="фильтр по имени ноды")
    p.add_argument("--out", default="", help="сохранить в файл")
    p.add_argument("--no-audit", action="store_true")
    p.set_defaults(fn=cmd_report)

    p = sub.add_parser("audit", help="только аудит sysctl/лимитов")
    p.set_defaults(fn=cmd_audit)
    p = sub.add_parser("install", help="поставить как systemd-сервис")
    p.set_defaults(fn=cmd_install)
    p = sub.add_parser("uninstall", help="убрать сервис")
    p.set_defaults(fn=cmd_uninstall)

    a = ap.parse_args()
    if not a.cmd:
        ap.print_help()
        return
    a.fn(a)


if __name__ == "__main__":
    main()
