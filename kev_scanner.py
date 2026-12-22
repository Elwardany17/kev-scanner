#!/usr/bin/env python3
"""
kev_scanner.py — full active recon + common vuln + KEV verification.

Phases:
  1. Resolve IP — getaddrinfo, www-prefix fallback, DoH (Cloudflare/Google),
     nslookup/dig/host subprocess fallback
  2. Port scan — TCP connect over common + extended port set
  3. Service fingerprint per open port (banner grab, protocol detect,
     version extraction)
  4. OS detection — HTTP header patterns, SSH banner, service mix
  5. Common vuln checks — default creds per service, anonymous access
     (FTP/LDAP/SMB/Redis/Mongo/Memcached), exposed admin panels,
     exposed secrets (.git, .env, .svn, backups), TLS issues,
     directory listing, phpinfo, server-status, actuator, metrics
  6. KEV CSV integration — CVEs checked against discovered services

Usage:
    python kev_scanner.py fci.sohag-univ.edu.eg
    python kev_scanner.py https://target.example --kev-csv known.csv
    python kev_scanner.py targets.txt --threads 20 --json report.json
    python kev_scanner.py target --ports top20 --debug
    python kev_scanner.py target --dns https://cloudflare-dns.com/dns-query
"""

import argparse
import csv
import datetime
import ipaddress
import json
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from urllib import request, error
from urllib.parse import quote, urlparse, urlencode

DEFAULT_UA = ("Mozilla/5.0 (compatible; KEVScanner/3.1; "
              "+https://www.cisa.gov/known-exploited-vulnerabilities-catalog)")
MAX_BODY = 2 * 1024 * 1024
DEFAULT_TIMEOUT = 10
DEFAULT_PORT_TIMEOUT = 3


# ------------------------------------------------------------------ banner

LOGO = [
    r"$$$$$$$$\  $$$$$$\                           $$\ $$\                           ",
    r"$$  _____|$$  __$$\                          $$ |\__|                          ",
    r"$$ |      $$ /  \__|$$$$$$\  $$$$$$$\   $$$$$$$ |$$\ $$$$$$$\   $$$$$$\        ",
    r"$$$$$\    $$$$\    $$  __$$\ $$  __$$\ $$  __$$ |$$ |$$  __$$\  \____$$\       ",
    r"$$  __|   $$  _|   $$$$$$$$ |$$ |  $$ |$$ /  $$ |$$ |$$ |  $$ | $$$$$$$ |      ",
    r"$$ |      $$ |     $$   ____|$$ |  $$ |$$ |  $$ |$$ |$$ |  $$ |$$  __$$ |      ",
    r"$$$$$$$$\ $$ |     \$$$$$$$\ $$ |  $$ |\$$$$$$$ |$$ |$$ |  $$ |\$$$$$$$ |      ",
    r"\________|\__|      \_______|\__|  \__| \_______|\__|\__|  \__| \_______|      ",
]

LOGO_COLORS = [
    (255,  35,  35), (255,  70,  35), (255, 105,  40), (255, 140,  45),
    (255, 175,  45), (255, 205,  50), (255, 225,  70), (255, 245, 110),
]
_RESET = "\033[0m"


def print_banner():
    color = sys.stderr.isatty()
    for line, (r, g, b) in zip(LOGO, LOGO_COLORS):
        if color:
            print(f"\033[38;2;{r};{g};{b}m{line}{_RESET}", file=sys.stderr)
        else:
            print(line, file=sys.stderr)
    sub = "   KEV SCANNER   ·   recon + verify   ·   live target"
    if color:
        print(f"\033[38;2;140;140;160m{sub}{_RESET}", file=sys.stderr)
    else:
        print(sub, file=sys.stderr)
    print(file=sys.stderr)


# ------------------------------------------------------------------ model

@dataclass
class Finding:
    category: str
    title: str
    status: str
    severity: str
    evidence: list = field(default_factory=list)
    extra: dict = field(default_factory=dict)


@dataclass
class Service:
    port: int
    protocol: str
    name: str = ""
    banner: str = ""
    version: str = ""
    product: str = ""


@dataclass
class ScanResult:
    target: str
    hostname: str = ""
    ips: list = field(default_factory=list)
    os_guess: str = ""
    os_evidence: list = field(default_factory=list)
    ports_open: list = field(default_factory=list)
    services: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)


# ------------------------------------------------------------------ ports

TOP_20_PORTS = [80, 443, 22, 21, 25, 53, 110, 143, 3306, 3389,
                5432, 6379, 8080, 8443, 8000, 9000, 445, 139, 23, 110]

TOP_100_PORTS = sorted(set(TOP_20_PORTS + [
    1, 7, 9, 13, 17, 19, 37, 53, 79, 81, 88, 102, 111, 113, 119, 123,
    135, 137, 138, 139, 143, 161, 162, 179, 199, 389, 427, 443, 444,
    445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 593, 631, 636,
    646, 873, 990, 993, 995, 1025, 1080, 1433, 1434, 1521, 1723, 1883,
    1900, 2049, 2181, 2375, 2376, 3000, 3128, 3260, 3306, 3389, 4444,
    4567, 5000, 5060, 5432, 5672, 5900, 5901, 5984, 6379, 6443, 7001,
    7002, 8000, 8001, 8008, 8009, 8010, 8032, 8080, 8081, 8082, 8086,
    8088, 8090, 8161, 8181, 8200, 8300, 8400, 8500, 8888, 9000, 9001,
    9042, 9090, 9092, 9100, 9200, 9300, 9418, 10000, 11211, 15672,
    25565, 27017, 27018, 50000, 50070, 50075, 61616
]))

ALL_PORTS = sorted(set(TOP_100_PORTS + list(range(1, 1025)) + [
    1433, 1521, 2049, 2181, 2375, 2376, 3000, 3306, 3389, 4444, 5000,
    5432, 5672, 5900, 5984, 6379, 6443, 7001, 8000, 8080, 8443, 8500,
    8888, 9000, 9090, 9200, 9300, 11211, 27017, 50000
]))

PORT_HINTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios", 143: "imap", 161: "snmp", 179: "bgp",
    389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    587: "smtp", 636: "ldaps", 873: "rsync", 993: "imaps",
    995: "pop3s", 1080: "socks", 1433: "mssql", 1521: "oracle",
    1883: "mqtt", 2049: "nfs", 2181: "zookeeper", 2375: "docker",
    2376: "docker-tls", 3000: "http", 3128: "squid", 3260: "iscsi",
    3306: "mysql", 3389: "rdp", 4444: "unknown", 4567: "http",
    5000: "http", 5432: "postgres", 5672: "amqp", 5900: "vnc",
    5901: "vnc", 5984: "couchdb", 6379: "redis", 6443: "kubernetes",
    7001: "weblogic", 8000: "http", 8008: "http", 8009: "ajp13",
    8080: "http", 8081: "http", 8086: "influxdb", 8088: "http",
    8161: "activemq", 8181: "http", 8443: "https", 8500: "consul",
    8888: "http", 9000: "http", 9042: "cassandra", 9090: "prometheus",
    9092: "kafka", 9100: "jetdirect", 9200: "elasticsearch",
    9300: "elasticsearch", 9418: "git", 11211: "memcached",
    15672: "rabbitmq-mgmt", 27017: "mongodb", 27018: "mongodb",
    50000: "db2", 50070: "hadoop-nn", 61616: "activemq-openwire",
}


# ------------------------------------------------------------------ http client

class _NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Http:
    def __init__(self, timeout=DEFAULT_TIMEOUT, verify=False,
                 user_agent=DEFAULT_UA, follow_redirects=False):
        self.timeout = timeout
        self.verify = verify
        self.user_agent = user_agent
        self.follow_redirects = follow_redirects
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self._ctx = ctx

    def _opener(self):
        o = request.build_opener(request.HTTPSHandler(context=self._ctx))
        if not self.follow_redirects:
            o.add_handler(_NoRedirect())
        return o

    def _request(self, req, timeout):
        try:
            with self._opener().open(req, timeout=timeout) as r:
                body = r.read(MAX_BODY)
                return {"status": r.status, "headers": dict(r.headers),
                        "body": body, "url": r.geturl(), "error": None,
                        "elapsed_ms": 0}
        except error.HTTPError as e:
            try:
                body = e.read(MAX_BODY)
            except Exception:
                body = b""
            return {"status": e.code, "headers": dict(e.headers),
                    "body": body, "url": req.full_url, "error": str(e),
                    "elapsed_ms": 0}
        except Exception as e:
            return {"status": 0, "headers": {}, "body": b"",
                    "url": req.full_url, "error": str(e), "elapsed_ms": 0}

    def get(self, url, headers=None, timeout=None):
        req = request.Request(url, method="GET")
        req.add_header("User-Agent", self.user_agent)
        req.add_header("Accept", "*/*")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        t0 = time.perf_counter()
        r = self._request(req, timeout or self.timeout)
        r["elapsed_ms"] = (time.perf_counter() - t0) * 1000
        return r

    def post(self, url, data=None, headers=None, timeout=None):
        if isinstance(data, dict):
            data = urlencode(data).encode()
        elif isinstance(data, str):
            data = data.encode()
        elif data is None:
            data = b""
        req = request.Request(url, data=data, method="POST")
        req.add_header("User-Agent", self.user_agent)
        req.add_header("Accept", "*/*")
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        t0 = time.perf_counter()
        r = self._request(req, timeout or self.timeout)
        r["elapsed_ms"] = (time.perf_counter() - t0) * 1000
        return r


# ------------------------------------------------------------------ DNS resolution (layered)

def clean_host(target):
    """Extract bare hostname from any target format."""
    target = (target or "").strip()
    if not target:
        return ""
    parsed = urlparse(target if "://" in target else f"//{target}")
    host = parsed.hostname or ""
    return host.strip().rstrip(".")


def _doh_query(host, doh_url, qtype="A"):
    """Query a DoH endpoint. Returns list of IP strings."""
    ips = []
    sep = "&" if "?" in doh_url else "?"
    url = f"{doh_url}{sep}name={quote(host)}&type={qtype}"
    req = request.Request(url, method="GET")
    req.add_header("Accept", "application/dns-json")
    req.add_header("User-Agent", DEFAULT_UA)
    try:
        with request.urlopen(req, timeout=6) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        for ans in data.get("Answer", []) or []:
            if ans.get("type") not in (1, 28):
                continue
            ip = (ans.get("data") or "").strip()
            try:
                ipaddress.ip_address(ip)
                ips.append(ip)
            except ValueError:
                pass
    except Exception:
        pass
    return ips


def _subprocess_resolve(host):
    """Try nslookup / dig / host if available on PATH."""
    ips = []
    for cmd in (["nslookup", host],
                ["dig", "+short", host],
                ["dig", "+short", "A", host],
                ["host", host]):
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=6, text=True)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        except Exception:
            continue
        if r.returncode != 0 or not r.stdout:
            continue
        for m in re.finditer(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b",
                              r.stdout):
            ip = m.group(1)
            if not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
        for m in re.finditer(r"((?:[0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F:]+)",
                              r.stdout):
            ip = m.group(1)
            try:
                ipaddress.ip_address(ip)
                if ip not in ips:
                    ips.append(ip)
            except ValueError:
                pass
        if ips:
            break
    return ips


def resolve_host(target, doh_url=None, debug=False):
    """Return (hostname, [ipv4...], [ipv6...], [errors...])."""
    host = clean_host(target)
    errors = []
    if not host:
        return "", [], [], ["empty hostname — target malformed"]
    if debug:
        errors.append(f"parsed hostname from target: {host!r}")

    # already an IP?
    try:
        ipaddress.ip_address(host)
        if ":" in host:
            return host, [], [host], errors
        return host, [host], [], errors
    except ValueError:
        pass

    v4, v6 = [], []

    # layer 1: getaddrinfo
    try:
        for info in socket.getaddrinfo(host, 0, socket.AF_UNSPEC,
                                       socket.SOCK_STREAM):
            af, _, _, _, sockaddr = info
            ip = sockaddr[0]
            if af == socket.AF_INET and ip not in v4:
                v4.append(ip)
            elif af == socket.AF_INET6 and ip not in v6:
                v6.append(ip)
    except socket.gaierror as e:
        if debug:
            errors.append(f"getaddrinfo: {e}")
    except Exception as e:
        if debug:
            errors.append(f"getaddrinfo: {type(e).__name__}: {e}")

    # layer 2: www-prefixed fallback
    if not (v4 or v6) and not host.startswith("www.") and host.count(".") >= 2:
        try:
            for info in socket.getaddrinfo("www." + host, 0, socket.AF_UNSPEC,
                                           socket.SOCK_STREAM):
                af, _, _, _, sockaddr = info
                ip = sockaddr[0]
                if af == socket.AF_INET and ip not in v4:
                    v4.append(ip)
                elif af == socket.AF_INET6 and ip not in v6:
                    v6.append(ip)
            if v4 or v6:
                errors.append(f"resolved via www-prefixed variant "
                              f"('www.{host}')")
        except socket.gaierror as e:
            if debug:
                errors.append(f"getaddrinfo(www.{host}): {e}")

    # layer 3: DoH
    if not (v4 or v6):
        endpoints = [doh_url] if doh_url else [
            "https://cloudflare-dns.com/dns-query",
            "https://dns.google/resolve",
        ]
        for ep in endpoints:
            if not ep:
                continue
            a_ips = _doh_query(host, ep, "A")
            aaaa_ips = _doh_query(host, ep, "AAAA")
            new_v4 = [ip for ip in a_ips if ip not in v4 and ":" not in ip]
            new_v6 = [ip for ip in aaaa_ips if ip not in v6 and ":" in ip]
            v4.extend(new_v4)
            v6.extend(new_v6)
            if v4 or v6:
                errors.append(f"resolved via DoH {ep}")
                break

    # layer 4: subprocess tools
    if not (v4 or v6):
        ips = _subprocess_resolve(host)
        for ip in ips:
            if ":" in ip:
                if ip not in v6:
                    v6.append(ip)
            else:
                if ip not in v4:
                    v4.append(ip)
        if ips:
            errors.append("resolved via subprocess (nslookup/dig/host)")

    if not (v4 or v6):
        errors.append(f"DNS failed: no A/AAAA record for {host!r}")
        errors.append("try: nslookup <host> 8.8.8.8 | dig +short <host>")
        errors.append("hint: --dns https://cloudflare-dns.com/dns-query forces DoH")

    return host, v4, v6, errors


# ------------------------------------------------------------------ port scan

def _tcp_connect(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def scan_ports(host, ports, threads=100, timeout=DEFAULT_PORT_TIMEOUT):
    open_ports = []
    with ThreadPoolExecutor(max_workers=threads) as ex:
        futs = {ex.submit(_tcp_connect, host, p, timeout): p for p in ports}
        for fut in as_completed(futs):
            p = futs[fut]
            if fut.result():
                open_ports.append(p)
    return sorted(open_ports)


# ------------------------------------------------------------------ service fingerprint

def grab_banner(host, port, timeout=5, send=None):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if send:
                s.sendall(send)
            data = b""
            try:
                while len(data) < 2048:
                    chunk = s.recv(1024)
                    if not chunk:
                        break
                    data += chunk
                    if b"\n" in data or len(data) >= 512:
                        break
            except socket.timeout:
                pass
            return data
    except Exception:
        return b""


def identify_service(host, port, hint):
    svc = Service(port=port, protocol="tcp", name=hint or "")

    b = grab_banner(host, port, timeout=4)
    if b:
        text = b[:512].decode("latin-1", "replace").strip()
        svc.banner = text
        first_line = text.splitlines()[0] if text else ""

        if first_line.startswith("SSH-"):
            svc.name = "ssh"
            m = re.search(r"SSH-[\d.]+-(\S+)", first_line)
            if m:
                svc.version = m.group(1)
            if "OpenSSH" in first_line:
                svc.product = "OpenSSH"
                m2 = re.search(r"OpenSSH[_-](\d+\.\d+\S*)", first_line)
                if m2:
                    svc.version = m2.group(1)
            return svc

        if first_line.startswith("220") and "FTP" in text.upper():
            svc.name = "ftp"
            svc.product = "FTP"
            return svc

        if first_line.startswith("220") and "SMTP" in text.upper():
            svc.name = "smtp"
            return svc

        if b"\x00" in b and b"mysql" in b.lower():
            svc.name = "mysql"
            m = re.search(rb"(\d+\.\d+\.\d+[^\x00]*)", b)
            if m:
                svc.version = m.group(1).decode("latin-1", "replace")[:32]
            return svc

        if first_line.startswith("RFB "):
            svc.name = "vnc"
            svc.version = first_line
            return svc

        if b.startswith(b"+OK"):
            svc.name = "pop3"
            return svc
        if b.startswith(b"* OK"):
            svc.name = "imap"
            return svc

    if port in (80, 443, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 3000, 5000):
        scheme = "https" if port in (443, 8443) else "http"
        try:
            http = Http(timeout=5, verify=False)
            r = http.get(f"{scheme}://{host}:{port}/")
            if r["status"]:
                svc.name = "https" if scheme == "https" else "http"
                srv = r["headers"].get("Server", "") or \
                      r["headers"].get("server", "")
                svc.banner = f"{svc.name} {r['status']} {srv}".strip()
                if srv:
                    svc.product = srv.split("/")[0]
                    m = re.search(r"(\d+(?:\.\d+){1,3})", srv)
                    if m:
                        svc.version = m.group(1)
                return svc
        except Exception:
            pass

    if port == 6379:
        b = grab_banner(host, port, timeout=3, send=b"PING\r\n")
        if b.startswith(b"+PONG"):
            svc.name = "redis"
            svc.banner = b[:80].decode("latin-1", "replace")
            return svc

    if port == 11211:
        b = grab_banner(host, port, timeout=3, send=b"stats\r\n")
        if b"STAT" in b:
            svc.name = "memcached"
            return svc

    if port == 5432:
        try:
            with socket.create_connection((host, port), timeout=3) as s:
                s.settimeout(3)
                s.sendall(struct.pack("!II", 8, 80877103))
                resp = s.recv(1)
                if resp in (b"S", b"N"):
                    svc.name = "postgres"
                    svc.banner = f"SSL={resp.decode()}"
                    return svc
        except Exception:
            pass

    if port == 3389:
        try:
            with socket.create_connection((host, port), timeout=3) as s:
                s.settimeout(3)
                x224 = (b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00"
                        b"\x08\x00\x03\x00\x00\x00")
                s.sendall(x224)
                resp = s.recv(64)
                if resp and resp[0] == 0x03:
                    svc.name = "rdp"
                    svc.banner = "RDP connection response"
                    return svc
        except Exception:
            pass

    if port == 445:
        try:
            with socket.create_connection((host, port), timeout=3) as s:
                s.settimeout(3)
                smb = (b"\x00\x00\x00\x85\xff\x53\x4d\x42\x72\x00\x00\x00\x00"
                       b"\x18\x53\xc8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                       b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                       b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                       b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                       b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                       b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                       b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                       b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                       b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                       b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
                s.sendall(smb)
                resp = s.recv(512)
                if b"\xffSMB" in resp or b"\xfeSMB" in resp:
                    svc.name = "smb"
                    svc.banner = "SMB negotiate response"
                    return svc
        except Exception:
            pass

    if port in (389, 636):
        try:
            with socket.create_connection((host, port), timeout=3) as s:
                s.settimeout(3)
                bind_req = b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"
                s.sendall(bind_req)
                resp = s.recv(256)
                if resp:
                    svc.name = "ldap" if port == 389 else "ldaps"
                    if len(resp) > 9 and resp[7:9] == b"\x0d\x01":
                        code = resp[9]
                        svc.banner = f"bind result={code}"
                        svc.version = "anonymous" if code == 0 else ""
                    return svc
        except Exception:
            pass

    if not svc.name:
        svc.name = "unknown"
    return svc


# ------------------------------------------------------------------ OS detection

def detect_os(host, http_results, services):
    evidence = []
    score_linux = 0
    score_windows = 0
    score_bsd = 0

    for r in http_results:
        hdr_blob = " ".join(f"{k}:{v}" for k, v in
                            r.get("headers", {}).items()).lower()
        body_start = (r.get("body") or b"")[:4096].decode(
            "latin-1", "replace").lower()

        if "ubuntu" in hdr_blob or "debian" in hdr_blob:
            score_linux += 2
            evidence.append("HTTP header: Ubuntu/Debian")
        if "centos" in hdr_blob or "redhat" in hdr_blob or "rhel" in hdr_blob:
            score_linux += 2
            evidence.append("HTTP header: CentOS/RHEL")
        if "microsoft-iis" in hdr_blob:
            score_windows += 3
            evidence.append("HTTP header: Microsoft-IIS")
        if "x-aspnet-version" in hdr_blob:
            score_windows += 2
            evidence.append("X-AspNet-Version → Windows")
        if "freebsd" in hdr_blob or "openbsd" in hdr_blob or "netbsd" in hdr_blob:
            score_bsd += 2
            evidence.append("HTTP header: BSD")
        if "x-powered-by" in hdr_blob and "php" in hdr_blob:
            score_linux += 1
            evidence.append("X-Powered-By: PHP → typically Linux")
        if "server: nginx" in hdr_blob:
            score_linux += 1
            evidence.append("Server: nginx → typically Linux")
        if "/var/www" in body_start or "/usr/share" in body_start:
            score_linux += 2
            evidence.append("Stack trace reveals Linux filesystem paths")

    for svc in services:
        if svc.name == "ssh":
            bl = svc.banner.lower()
            if "ubuntu" in bl or "debian" in bl:
                score_linux += 2
                evidence.append(f"SSH banner: {svc.banner[:60]}")
            elif "freebsd" in bl or "openbsd" in bl:
                score_bsd += 2
                evidence.append(f"SSH banner: {svc.banner[:60]}")
        if svc.name == "smb":
            score_windows += 2
            evidence.append("SMB open → likely Windows")
        if svc.name == "rdp":
            score_windows += 2
            evidence.append("RDP open → likely Windows")
        if svc.name == "netbios":
            score_windows += 1
            evidence.append("NetBIOS open → likely Windows")

    candidates = [("Linux", score_linux),
                  ("Windows", score_windows),
                  ("BSD", score_bsd)]
    candidates.sort(key=lambda c: -c[1])
    top, top_score = candidates[0]
    if top_score < 2:
        return "unknown (insufficient evidence)", evidence
    return top, evidence


# ------------------------------------------------------------------ vuln checks

def check_ftp_anonymous(host, port):
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            s.settimeout(5)
            s.recv(1024)
            s.sendall(b"USER anonymous\r\n")
            s.recv(1024)
            s.sendall(b"PASS anonymous\r\n")
            resp = s.recv(1024).decode("latin-1", "replace")
        if resp.startswith("230"):
            return Finding(
                category="vuln", title="FTP anonymous login",
                status="confirmed", severity="high",
                evidence=[f"port {port}: USER anonymous/PASS anonymous → 230"],
                extra={"port": port}
            )
    except Exception:
        pass
    return None


def check_smb_smb1(host, port):
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            s.settimeout(5)
            smb1_req = (b"\x00\x00\x00\x85\xff\x53\x4d\x42\x72\x00\x00\x00\x00"
                        b"\x18\x53\xc8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
                        b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
            s.sendall(smb1_req)
            resp = s.recv(512)
        if b"\xffSMB" in resp:
            return Finding(
                category="vuln", title="SMB1 protocol enabled (weak)",
                status="confirmed", severity="medium",
                evidence=[f"port {port}: SMB1 negotiate accepted — disable SMB1"],
                extra={"port": port}
            )
    except Exception:
        pass
    return None


def check_redis_noauth(host, port):
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            s.settimeout(5)
            s.sendall(b"PING\r\n")
            resp = s.recv(256)
        if resp.startswith(b"+PONG"):
            info = b""
            try:
                with socket.create_connection((host, port), timeout=5) as s:
                    s.settimeout(5)
                    s.sendall(b"INFO server\r\n")
                    info = s.recv(2048)
            except Exception:
                pass
            m = re.search(rb"redis_version:(\S+)", info)
            ver = m.group(1).decode() if m else "?"
            return Finding(
                category="vuln", title="Redis unauthenticated access",
                status="confirmed", severity="critical",
                evidence=[f"port {port}: PING → +PONG; version={ver}"],
                extra={"port": port, "version": ver}
            )
    except Exception:
        pass
    return None


def check_memcached_noauth(host, port):
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            s.settimeout(5)
            s.sendall(b"stats\r\n")
            resp = s.recv(2048)
        if b"STAT" in resp:
            return Finding(
                category="vuln", title="Memcached unauthenticated access",
                status="confirmed", severity="high",
                evidence=[f"port {port}: stats returned without auth"],
                extra={"port": port}
            )
    except Exception:
        pass
    return None


def check_ldap_anonymous(host, port):
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            s.settimeout(5)
            bind_req = b"\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"
            s.sendall(bind_req)
            resp = s.recv(256)
        if len(resp) > 9 and resp[7:9] == b"\x0d\x01" and resp[9] == 0:
            return Finding(
                category="vuln", title="LDAP anonymous bind accepted",
                status="confirmed", severity="high",
                evidence=[f"port {port}: anonymous LDAP bind returned code=0"],
                extra={"port": port}
            )
    except Exception:
        pass
    return None


DEFAULT_CREDS = [
    ("admin", "admin"), ("admin", "password"), ("admin", ""),
    ("admin", "admin123"), ("root", "root"), ("root", "toor"),
    ("administrator", "administrator"), ("admin", "changeme"),
    ("admin", "cisco"), ("admin", "fortinet"), ("admin", "admin@123"),
    ("admin", "Admin@123"), ("admin", "Admin123"),
    ("user", "user"), ("guest", "guest"),
]


def check_http_default_creds(http, base):
    login_paths = [
        "/admin/login", "/admin/login.php", "/admin/index.php",
        "/login", "/login.php", "/signin", "/auth",
        "/wp-login.php", "/wp-admin/", "/administrator",
        "/manager/html", "/console", "/cpanel", "/phpmyadmin/",
        "/phpmyadmin/index.php", "/pma/", "/adminer.php",
    ]
    findings = []
    for path in login_paths:
        base_r = http.post(base + path, data={
            "username": "kevscan_nonexistent",
            "password": "kevscan_nonexistent",
            "user": "kevscan_nonexistent",
            "pass": "kevscan_nonexistent",
            "login": "1",
        })
        if base_r["status"] in (0, 404):
            continue
        base_body_l = base_r["body"].lower()
        for u, p in DEFAULT_CREDS:
            r = http.post(base + path, data={
                "username": u, "password": p, "user": u, "pass": p,
                "login": "1", "submit": "Login",
            })
            if r["status"] in (301, 302, 303, 307):
                loc = (r["headers"].get("Location", "") or "").lower()
                if loc and "login" not in loc and "error" not in loc \
                        and "signin" not in loc:
                    findings.append(Finding(
                        category="vuln",
                        title=f"Default credentials: {path}",
                        status="confirmed", severity="critical",
                        evidence=[f"{path} → {u}/{p} → redirect to {loc[:80]}"],
                        extra={"path": path, "creds": f"{u}/{p}"}
                    ))
                    return findings
            rb = r["body"].lower()
            if len(rb) > len(base_body_l) + 150 and any(
                m in rb and m not in base_body_l
                for m in (b"dashboard", b"welcome", b"logout", b"sign out",
                          b"logged in", b"profile", b"admin panel")
            ):
                findings.append(Finding(
                    category="vuln",
                    title=f"Default credentials: {path}",
                    status="confirmed", severity="critical",
                    evidence=[f"{path} → {u}/{p} → success marker in body"],
                    extra={"path": path, "creds": f"{u}/{p}"}
                ))
                return findings
    return findings


EXPOSED_PATHS = [
    ("/.git/HEAD",          b"ref: refs/heads/",        "Exposed .git directory", "high"),
    ("/.svn/entries",       b"svn",                     "Exposed .svn directory", "high"),
    ("/.env",               b"APP_KEY=",                "Exposed .env file", "critical"),
    ("/.env",               b"DB_PASSWORD=",            "Exposed .env file", "critical"),
    ("/.env",               b"AWS_",                    "Exposed .env with AWS keys", "critical"),
    ("/config.php.bak",     b"<?php",                   "Exposed PHP backup", "high"),
    ("/wp-config.php.bak",  b"DB_",                     "Exposed wp-config backup", "critical"),
    ("/backup.sql",         b"INSERT INTO",             "Exposed SQL backup", "critical"),
    ("/backup.zip",         b"PK\x03\x04",              "Exposed backup archive", "high"),
    ("/phpinfo.php",        b"phpinfo()",               "phpinfo() exposed", "medium"),
    ("/info.php",           b"phpinfo()",               "phpinfo() exposed", "medium"),
    ("/server-status",      b"Apache Server Status",    "Apache server-status exposed", "medium"),
    ("/server-info",        b"Apache Server Information", "Apache server-info exposed", "medium"),
    ("/.htaccess",          b"RewriteEngine",           "Exposed .htaccess", "medium"),
    ("/.htpasswd",          b":$apr1$",                 "Exposed .htpasswd hash file", "critical"),
    ("/web.config",         b"<configuration>",         "Exposed web.config", "medium"),
    ("/robots.txt",         b"Disallow:",               "robots.txt", "info"),
    ("/sitemap.xml",        b"<urlset",                 "sitemap.xml", "info"),
    ("/actuator",           b'"status"',                "Spring Boot actuator exposed", "high"),
    ("/actuator/env",       b"activeProfiles",          "Spring Boot actuator/env exposed", "critical"),
    ("/actuator/health",    b'"status":"UP"',           "Spring Boot actuator/health", "low"),
    ("/metrics",            b"# HELP",                  "Prometheus metrics exposed", "medium"),
    ("/api/swagger.json",   b"swagger",                 "Swagger API docs", "medium"),
    ("/swagger-ui.html",    b"swagger",                 "Swagger UI", "medium"),
    ("/api-docs",           b"swagger",                 "Swagger API docs", "medium"),
    ("/graphql",            b"__schema",                "GraphQL introspection", "medium"),
    ("/.well-known/security.txt", b"Contact:",          "security.txt", "info"),
    ("/debug",              b"traceback",               "Debug page exposed", "high"),
    ("/console",            b"console",                 "Console panel", "high"),
    ("/admin",              b"dashboard",               "Admin panel accessible", "medium"),
    ("/api/actuator",       b'"status"',                "Actuator API exposed", "high"),
    ("/jenkins/",           b"Jenkins",                 "Jenkins exposed", "high"),
    ("/.aws/credentials",   b"aws_access_key_id",       "AWS credentials exposed", "critical"),
]


def check_exposed_paths(http, base):
    findings = []
    for path, marker, title, sev in EXPOSED_PATHS:
        r = http.get(base + path)
        if r["status"] == 200 and marker in r["body"]:
            findings.append(Finding(
                category="exposure", title=title,
                status="confirmed", severity=sev,
                evidence=[f"{path} → 200 with {marker[:32]!r}"],
                extra={"path": path}
            ))
        elif r["status"] == 200 and path in (
            "/robots.txt", "/sitemap.xml", "/.well-known/security.txt"
        ):
            findings.append(Finding(
                category="exposure", title=title,
                status="detected", severity="info",
                evidence=[f"{path} → 200 ({len(r['body'])} bytes)"],
                extra={"path": path}
            ))
    return findings


def check_directory_listing(http, base):
    findings = []
    for path in ("/", "/files/", "/images/", "/uploads/", "/assets/",
                 "/static/", "/media/", "/backup/", "/data/"):
        r = http.get(base + path)
        if r["status"] == 200:
            body = (r["body"] or b"")[:2048].decode(
                "latin-1", "replace").lower()
            if "index of /" in body or "directory listing for" in body:
                findings.append(Finding(
                    category="exposure", title=f"Directory listing: {path}",
                    status="confirmed", severity="medium",
                    evidence=[f"{path} → directory listing exposed"],
                    extra={"path": path}
                ))
    return findings


def check_tls(base):
    findings = []
    host = clean_host(base)
    if not host:
        return findings
    parsed = urlparse(base if "://" in base else f"https://{base}")
    port = parsed.port or 443
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=5) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert()
                version = ss.version()
        if not cert:
            findings.append(Finding(
                category="exposure", title="TLS certificate not parseable",
                status="detected", severity="low",
                evidence=[f"{host}:{port}: no certificate"]
            ))
        else:
            not_after = cert.get("notAfter")
            if not_after:
                try:
                    exp = datetime.datetime.strptime(
                        not_after, "%b %d %H:%M:%S %Y %Z")
                    days_left = (exp - datetime.datetime.utcnow()).days
                    if days_left < 0:
                        findings.append(Finding(
                            category="exposure",
                            title="TLS certificate expired",
                            status="confirmed", severity="high",
                            evidence=[f"cert expired {abs(days_left)} days ago"]
                        ))
                    elif days_left < 30:
                        findings.append(Finding(
                            category="exposure",
                            title="TLS certificate expires soon",
                            status="detected", severity="low",
                            evidence=[f"cert expires in {days_left} days"]
                        ))
                except Exception:
                    pass
        if version in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append(Finding(
                category="exposure",
                title=f"Weak TLS version negotiated: {version}",
                status="confirmed", severity="medium",
                evidence=[f"server accepted {version}"]
            ))
    except Exception:
        pass
    return findings


# ------------------------------------------------------------------ HTTP recon

def http_recon(http, base):
    findings = []
    r = http.get(base + "/")
    if r["status"] == 0:
        return findings
    headers = r["headers"]
    hdr_lower = {k.lower(): v for k, v in headers.items()}

    missing = []
    for h in ("strict-transport-security", "content-security-policy",
              "x-frame-options", "x-content-type-options",
              "referrer-policy", "permissions-policy"):
        if h not in hdr_lower:
            missing.append(h)
    if missing:
        findings.append(Finding(
            category="exposure", title="Missing security headers",
            status="detected", severity="low",
            evidence=[f"missing: {', '.join(missing)}"]
        ))

    if hdr_lower.get("access-control-allow-origin") == "*":
        findings.append(Finding(
            category="exposure", title="CORS allows any origin",
            status="confirmed", severity="medium",
            evidence=["Access-Control-Allow-Origin: *"]
        ))

    server = hdr_lower.get("server", "")
    if server and any(ch.isdigit() for ch in server):
        findings.append(Finding(
            category="exposure", title="Server version disclosed",
            status="detected", severity="info",
            evidence=[f"Server: {server}"]
        ))

    return findings


# ------------------------------------------------------------------ KEV integration

def load_cves(csv_path):
    if not csv_path:
        return []
    cves = []
    try:
        with open(csv_path, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                cves.append({
                    "cve_id": row.get("cveID", "").strip(),
                    "vendor": row.get("vendorProject", "").strip(),
                    "product": row.get("product", "").strip(),
                    "name": row.get("vulnerabilityName", "").strip(),
                    "cwes": row.get("cwes", "").strip(),
                })
    except FileNotFoundError:
        return []
    return cves


def check_kev_against_services(cves, services, http_results):
    findings = []
    service_products = set()
    for svc in services:
        if svc.product:
            service_products.add(svc.product.lower())
        if svc.name:
            service_products.add(svc.name.lower())
    for r in http_results:
        srv = r.get("headers", {}).get("Server", "") or \
              r.get("headers", {}).get("server", "")
        if srv:
            service_products.add(srv.split("/")[0].lower())
    for cve in cves:
        cp = cve["product"].lower()
        if not any(cp in sp or sp in cp for sp in service_products):
            continue
        findings.append(Finding(
            category="kev", title=f"{cve['cve_id']}: {cve['name']}",
            status="detected", severity="high",
            evidence=[f"product '{cve['product']}' discovered; "
                      f"verify {cve['cve_id']} manually against version"],
            extra={"cve": cve["cve_id"]}
        ))
    return findings


# ------------------------------------------------------------------ scanner

class Scanner:
    def __init__(self, http, cves=None, port_set=None, threads=100,
                 timing=True, post=True, doh_url=None, debug=False):
        self.http = http
        self.cves = cves or []
        self.port_set = port_set or TOP_100_PORTS
        self.threads = threads
        self.timing = timing
        self.post = post
        self.doh_url = doh_url
        self.debug = debug

    def scan(self, target):
        base = target.rstrip("/") if "://" in target else f"http://{target}"
        res = ScanResult(target=target)

        # 1. resolve (layered)
        host, v4, v6, dns_errors = resolve_host(
            target, doh_url=self.doh_url, debug=self.debug)
        res.hostname = host
        res.ips = v4 + v6
        res.errors.extend(dns_errors)
        if not (v4 or v6):
            res.errors.append("scan aborted: no IP resolved")
            return res

        scan_host = v4[0] if v4 else v6[0]

        # 2. port scan
        open_ports = scan_ports(scan_host, self.port_set,
                                threads=self.threads)
        res.ports_open = open_ports

        # 3. service fingerprint
        services = []
        for port in open_ports:
            hint = PORT_HINTS.get(port, "")
            svc = identify_service(scan_host, port, hint)
            services.append(svc)
        res.services = services

        # 4. HTTP(S) recon
        http_results = []
        http_ports = [s.port for s in services if s.name in ("http", "https")]
        for port in http_ports[:4]:
            scheme = "https" if port in (443, 8443) else "http"
            r = self.http.get(f"{scheme}://{scan_host}:{port}/")
            if r["status"]:
                http_results.append(r)

        # 5. OS detection
        os_guess, os_ev = detect_os(scan_host, http_results, services)
        res.os_guess = os_guess
        res.os_evidence = os_ev

        # 6. vuln checks per service
        findings = []
        for svc in services:
            if svc.name == "ftp":
                f = check_ftp_anonymous(scan_host, svc.port)
                if f:
                    findings.append(f)
            elif svc.name == "smb":
                f = check_smb_smb1(scan_host, svc.port)
                if f:
                    findings.append(f)
            elif svc.name == "redis":
                f = check_redis_noauth(scan_host, svc.port)
                if f:
                    findings.append(f)
            elif svc.name == "memcached":
                f = check_memcached_noauth(scan_host, svc.port)
                if f:
                    findings.append(f)
            elif svc.name in ("ldap", "ldaps"):
                f = check_ldap_anonymous(scan_host, svc.port)
                if f:
                    findings.append(f)

        # 7. HTTP-based checks
        if http_results:
            findings.extend(http_recon(self.http, base))
            findings.extend(check_exposed_paths(self.http, base))
            findings.extend(check_directory_listing(self.http, base))
            if self.post:
                findings.extend(check_http_default_creds(self.http, base))

        # 8. TLS check
        if 443 in open_ports or any(s.name == "https" for s in services):
            findings.extend(check_tls(base if base.startswith("https")
                                      else f"https://{host}"))

        # 9. KEV integration
        if self.cves:
            findings.extend(check_kev_against_services(
                self.cves, services, http_results))

        sev_order = {"critical": 0, "high": 1, "medium": 2,
                     "low": 3, "info": 4}
        findings.sort(key=lambda f: (sev_order.get(f.severity, 9),
                                     0 if f.status == "confirmed" else 1))
        res.findings = findings
        return res


# ------------------------------------------------------------------ report

def print_report(results, verbose=False):
    for res in results:
        print("=" * 74)
        print(f"TARGET: {res.target}")
        print("-" * 74)
        print(f"Hostname: {res.hostname}")
        print(f"IPs:      {', '.join(res.ips) if res.ips else 'none'}")
        print(f"OS:       {res.os_guess}")
        if verbose and res.os_evidence:
            for e in res.os_evidence:
                print(f"          · {e}")
        print()

        if res.ports_open:
            print(f"Open ports ({len(res.ports_open)}): "
                  f"{', '.join(str(p) for p in res.ports_open)}")
        else:
            print("Open ports: none")

        if res.services:
            print()
            print("Services:")
            for s in res.services:
                parts = [f"{s.port}/{s.protocol}"]
                parts.append(f"{s.name:<12}")
                if s.product:
                    parts.append(s.product[:32])
                if s.version:
                    parts.append(f"v{s.version[:24]}")
                if s.banner and not s.product:
                    parts.append(s.banner.splitlines()[0][:60])
                print("  " + "  ".join(parts))

        if res.findings:
            print()
            print("Findings:")
            for f in res.findings:
                print(f"  [{f.severity.upper():<8}] [{f.status:<10}] "
                      f"{f.category:<10} {f.title}")
                for e in f.evidence:
                    print(f"              · {e}")

            counts = {}
            for f in res.findings:
                counts[f.severity] = counts.get(f.severity, 0) + 1
            print()
            print("Summary: " + "  ".join(
                f"{k}={v}" for k, v in
                sorted(counts.items(),
                       key=lambda x: {"critical": 0, "high": 1,
                                      "medium": 2, "low": 3,
                                      "info": 4}.get(x[0], 9))
            ))
        else:
            print()
            print("Findings: none")

        if res.errors:
            print()
            print("Errors:")
            for e in res.errors:
                print(f"  ! {e}")
        print()


# ------------------------------------------------------------------ CLI

def load_targets(arg):
    if "://" in arg or "/" in arg or arg.endswith((".txt", ".list")):
        try:
            with open(arg) as f:
                return [ln.strip() for ln in f
                        if ln.strip() and not ln.startswith("#")]
        except (FileNotFoundError, IsADirectoryError):
            return [arg]
    return [arg]


def main():
    ap = argparse.ArgumentParser(
        description="Full active recon + common vuln + KEV verification"
    )
    ap.add_argument("target", help="Target URL, host, or file of targets")
    ap.add_argument("--kev-csv", metavar="FILE", default="",
                    help="Optional KEV CSV file to integrate")
    ap.add_argument("--ports", choices=["top20", "top100", "all"],
                    default="top100",
                    help="Port set to scan (default: top100)")
    ap.add_argument("--threads", type=int, default=100,
                    help="Port scan thread count (default: 100)")
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--port-timeout", type=int, default=3)
    ap.add_argument("--no-post", action="store_true",
                    help="Skip POST-based probes")
    ap.add_argument("--dns", metavar="URL", default="",
                    help="Force a specific DoH endpoint "
                         "(default: try Cloudflare then Google)")
    ap.add_argument("--debug", action="store_true",
                    help="Show DNS resolution attempts and errors")
    ap.add_argument("--json", metavar="FILE", help="Write JSON report")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    print_banner()

    cves = load_cves(args.kev_csv) if args.kev_csv else []
    if args.kev_csv:
        print(f"[+] loaded {len(cves)} CVEs from {args.kev_csv}",
              file=sys.stderr)

    targets = load_targets(args.target)
    if not targets:
        print("no targets", file=sys.stderr)
        return 1
    print(f"[+] {len(targets)} target(s)", file=sys.stderr)

    port_map = {"top20": TOP_20_PORTS,
                "top100": TOP_100_PORTS,
                "all": ALL_PORTS}
    port_set = port_map[args.ports]
    print(f"[+] scanning {len(port_set)} ports per target",
          file=sys.stderr)

    http = Http(timeout=args.timeout, verify=False)
    scanner = Scanner(http, cves=cves, port_set=port_set,
                      threads=args.threads, post=not args.no_post,
                      doh_url=args.dns or None,
                      debug=args.debug)

    results = []
    for t in targets:
        print(f"[+] scanning {t}...", file=sys.stderr)
        try:
            results.append(scanner.scan(t))
        except Exception as e:
            results.append(ScanResult(target=t, errors=[str(e)]))

    print_report(results, verbose=args.verbose)

    if args.json:
        with open(args.json, "w") as f:
            json.dump([asdict(r) for r in results], f, indent=2, default=str)
        print(f"[+] wrote {args.json}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())