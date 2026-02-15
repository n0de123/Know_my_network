import csv
import json
import platform
import re
import socket
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict, field
from ipaddress import ip_network

# ---- Optional SNMP dependency (install with: pip install pysnmp) ----
try:
    from pysnmp.hlapi import (
        SnmpEngine,
        CommunityData,
        UdpTransportTarget,
        ContextData,
        ObjectType,
        ObjectIdentity,
        getCmd,
    )
    SNMP_AVAILABLE = True
except Exception:
    SNMP_AVAILABLE = False

# ---------- Config ----------
DEFAULT_TIMEOUT = 0.7
DEFAULT_WORKERS = 200

COMMON_TCP_PORTS = [
    80, 443, 22, 445, 139, 3389, 53,
    8080, 8443, 8000,
    9100,        # printers (JetDirect)
    554,         # RTSP (cameras)
    21,          # FTP
    25, 587,     # SMTP
    631,         # IPP printing
]

HTTP_PORTS = {80, 8080, 8000}
HTTPS_PORTS = {443, 8443}
# ----------------------------------------


@dataclass
class BannerInfo:
    kind: str
    data: dict


@dataclass
class HostInfo:
    ip: str
    alive: bool
    mac: str | None = None
    rdns: str | None = None
    netbios: str | None = None
    open_ports: list[int] = field(default_factory=list)
    service_guess: list[str] = field(default_factory=list)
    banners: list[BannerInfo] = field(default_factory=list)
    snmp: dict | None = None


def is_windows() -> bool:
    return platform.system().lower().startswith("win")


def run(cmd: list[str]) -> str:
    p = subprocess.run(cmd, capture_output=True, text=False, shell=False)
    out = (p.stdout or b"") + (p.stderr or b"")
    return out.decode("utf-8", errors="ignore")


def detect_cidr_windows_safe() -> str | None:
    out = run(["ipconfig"])
    ips = re.findall(r"IPv4 Address[^\d]*([\d]+\.[\d]+\.[\d]+\.[\d]+)", out)
    if not ips:
        ips = re.findall(r"IPv4[^\d]*([\d]+\.[\d]+\.[\d]+\.[\d]+)", out)
    ip = next((x for x in ips if not x.startswith("169.254.")), None)
    if not ip:
        return None
    parts = ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"


def ping_host(ip: str, timeout_ms: int = 700) -> bool:
    if is_windows():
        out = run(["ping", "-n", "1", "-w", str(timeout_ms), ip])
        return ("TTL=" in out) or ("ttl=" in out)
    else:
        out = run(["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), ip])
        return "1 received" in out or "1 packets received" in out


def tcp_connect(ip: str, port: int, timeout: float) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((ip, port)) == 0
    except Exception:
        return False


def scan_ports(ip: str, ports: list[int], timeout: float) -> list[int]:
    open_ports: list[int] = []
    for p in ports:
        if tcp_connect(ip, p, timeout):
            open_ports.append(p)
    return open_ports


def parse_arp_table() -> dict[str, str]:
    out = run(["arp", "-a"])
    mapping: dict[str, str] = {}
    ip_re = r"(\d+\.\d+\.\d+\.\d+)"
    mac_re = r"([0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2}"
    for line in out.splitlines():
        ipm = re.search(ip_re, line)
        macm = re.search(mac_re, line)
        if ipm and macm:
            mapping[ipm.group(1)] = macm.group(0).replace("-", ":").lower()
    return mapping


def reverse_dns(ip: str) -> str | None:
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except Exception:
        return None


def netbios_name(ip: str) -> str | None:
    if not is_windows():
        return None
    out = run(["nbtstat", "-A", ip])
    m = re.search(r"^\s*([A-Z0-9\-_]{1,15})\s+<00>\s+UNIQUE", out, re.MULTILINE | re.IGNORECASE)
    return m.group(1) if m else None


def guess_services(ports: list[int], has_snmp: bool) -> list[str]:
    guesses = []
    for p in ports:
        if p in HTTP_PORTS:
            guesses.append("http")
        elif p in HTTPS_PORTS:
            guesses.append("https")
        elif p == 22:
            guesses.append("ssh")
        elif p in (445, 139):
            guesses.append("smb/netbios")
        elif p == 3389:
            guesses.append("rdp")
        elif p == 53:
            guesses.append("dns")
        elif p == 9100:
            guesses.append("printer-jetdirect")
        elif p == 631:
            guesses.append("printer-ipp")
        elif p == 554:
            guesses.append("rtsp")
        elif p == 21:
            guesses.append("ftp")
        elif p in (25, 587):
            guesses.append("smtp")
        else:
            guesses.append(f"tcp/{p}")

    if has_snmp:
        guesses.append("snmp")

    seen = set()
    out = []
    for g in guesses:
        if g not in seen:
            out.append(g)
            seen.add(g)
    return out


def grab_http_banner(ip: str, port: int, timeout: float) -> BannerInfo | None:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            req = b"HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            s.sendall(req)
            data = s.recv(4096).decode("utf-8", errors="ignore")
        server = None
        m = re.search(r"^Server:\s*(.+)$", data, re.MULTILINE | re.IGNORECASE)
        if m:
            server = m.group(1).strip()
        return BannerInfo(kind="http", data={"port": port, "server": server})
    except Exception:
        return None


def grab_http_title(ip: str, port: int, timeout: float) -> str | None:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            req = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            s.sendall(req)
            raw = b""
            while len(raw) < 20000:
                chunk = s.recv(4096)
                if not chunk:
                    break
                raw += chunk
        text = raw.decode("utf-8", errors="ignore")
        m = re.search(r"<title>\s*(.*?)\s*</title>", text, re.IGNORECASE | re.DOTALL)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()
            return title[:200]
        return None
    except Exception:
        return None


def grab_https_info(ip: str, port: int, timeout: float) -> BannerInfo | None:
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                cert = ssock.getpeercert() or {}
                try:
                    req = b"HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                    ssock.sendall(req)
                    data = ssock.recv(4096).decode("utf-8", errors="ignore")
                except Exception:
                    data = ""

        cn = None
        subject = cert.get("subject", [])
        for part in subject:
            for k, v in part:
                if k.lower() == "commonname":
                    cn = v
                    break

        issuer_cn = None
        issuer = cert.get("issuer", [])
        for part in issuer:
            for k, v in part:
                if k.lower() == "commonname":
                    issuer_cn = v
                    break

        not_after = cert.get("notAfter")

        server = None
        m = re.search(r"^Server:\s*(.+)$", data, re.MULTILINE | re.IGNORECASE)
        if m:
            server = m.group(1).strip()

        return BannerInfo(
            kind="https",
            data={
                "port": port,
                "cert_cn": cn,
                "issuer_cn": issuer_cn,
                "cert_notAfter": not_after,
                "server": server,
            },
        )
    except Exception:
        return None


def grab_ssh_banner(ip: str, port: int, timeout: float) -> BannerInfo | None:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = s.recv(200).decode("utf-8", errors="ignore").strip()
        if data:
            return BannerInfo(kind="ssh", data={"port": port, "banner": data[:200]})
        return None
    except Exception:
        return None


def grab_simple_greeting(ip: str, port: int, timeout: float, kind: str) -> BannerInfo | None:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = s.recv(300).decode("utf-8", errors="ignore").strip()
        if data:
            return BannerInfo(kind=kind, data={"port": port, "greeting": data[:300]})
        return None
    except Exception:
        return None


def gather_banners(ip: str, open_ports: list[int], timeout: float) -> list[BannerInfo]:
    banners: list[BannerInfo] = []
    for p in open_ports:
        if p in HTTP_PORTS:
            b = grab_http_banner(ip, p, timeout)
            if b:
                title = grab_http_title(ip, p, timeout)
                if title:
                    b.data["title"] = title
                banners.append(b)
        elif p in HTTPS_PORTS:
            b = grab_https_info(ip, p, timeout)
            if b:
                banners.append(b)
        elif p == 22:
            b = grab_ssh_banner(ip, p, timeout)
            if b:
                banners.append(b)
        elif p == 21:
            b = grab_simple_greeting(ip, p, timeout, "ftp")
            if b:
                banners.append(b)
        elif p in (25, 587):
            b = grab_simple_greeting(ip, p, timeout, "smtp")
            if b:
                banners.append(b)
    return banners


# ---------------- SNMP ----------------

SNMP_OIDS = {
    "sysDescr": "1.3.6.1.2.1.1.1.0",
    "sysObjectID": "1.3.6.1.2.1.1.2.0",
    "sysUpTime": "1.3.6.1.2.1.1.3.0",
    "sysContact": "1.3.6.1.2.1.1.4.0",
    "sysName": "1.3.6.1.2.1.1.5.0",
    "sysLocation": "1.3.6.1.2.1.1.6.0",
    "ifNumber": "1.3.6.1.2.1.2.1.0",
}

def snmp_get_bulk(ip: str, community: str, timeout: float, retries: int = 0) -> dict | None:
    if not SNMP_AVAILABLE:
        return None

    try:
        # SNMPv2c
        engine = SnmpEngine()
        auth = CommunityData(community, mpModel=1)
        target = UdpTransportTarget((ip, 161), timeout=timeout, retries=retries)
        ctx = ContextData()

        obj_types = [ObjectType(ObjectIdentity(oid)) for oid in SNMP_OIDS.values()]

        errorIndication, errorStatus, errorIndex, varBinds = next(
            getCmd(engine, auth, target, ctx, *obj_types)
        )

        if errorIndication or errorStatus:
            return None

        out = {}
        for (name, val) in varBinds:
            out[str(name)] = str(val)

        # Map to friendly keys
        friendly = {}
        for k, oid in SNMP_OIDS.items():
            friendly[k] = out.get(oid)

        # Cleanup some values
        return friendly
    except Exception:
        return None


# ---------------- Main scan ----------------

def scan_host(ip: str, timeout: float, snmp_enabled: bool, communities: list[str]) -> HostInfo:
    alive_ping = ping_host(ip, int(timeout * 1000))
    open_ports = scan_ports(ip, COMMON_TCP_PORTS, timeout)

    snmp_info = None
    if snmp_enabled and SNMP_AVAILABLE:
        for comm in communities:
            snmp_info = snmp_get_bulk(ip, comm, timeout=timeout, retries=0)
            if snmp_info:
                snmp_info["community_used"] = comm
                break

    alive = alive_ping or bool(open_ports) or bool(snmp_info)
    hi = HostInfo(ip=ip, alive=alive)

    if not alive:
        return hi

    hi.rdns = reverse_dns(ip)
    hi.netbios = netbios_name(ip)
    hi.open_ports = open_ports
    hi.snmp = snmp_info
    hi.service_guess = guess_services(open_ports, has_snmp=bool(snmp_info))
    hi.banners = gather_banners(ip, open_ports, timeout)

    if snmp_info:
        hi.banners.append(BannerInfo(kind="snmp", data=snmp_info))

    return hi


def scan_network(cidr: str, workers: int, timeout: float, snmp_enabled: bool, communities: list[str]) -> list[HostInfo]:
    net = ip_network(cidr, strict=False)

    host_count = net.num_addresses - 2 if net.num_addresses >= 4 else net.num_addresses
    if host_count > 4096:
        raise ValueError(f"CIDR too large ({host_count} hosts). Use /24 (example: 192.168.1.0/24).")

    ips = [str(ip) for ip in net.hosts()]
    print(f"[+] Scanning {cidr} ({len(ips)} hosts) ...")

    results: list[HostInfo] = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(scan_host, ip, timeout, snmp_enabled, communities): ip for ip in ips}
        for fut in as_completed(futs):
            try:
                results.append(fut.result())
            except Exception:
                pass

    arp = parse_arp_table()
    for h in results:
        if h.alive:
            h.mac = arp.get(h.ip)

    alive_results = [h for h in results if h.alive]
    alive_results.sort(key=lambda x: tuple(int(p) for p in x.ip.split(".")))
    return alive_results


def save_csv(path: str, hosts: list[HostInfo]) -> None:
    fields = ["ip", "mac", "rdns", "netbios", "open_ports", "service_guess", "snmp_sysName", "snmp_sysDescr", "banners"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for h in hosts:
            sn = h.snmp or {}
            row = {
                "ip": h.ip,
                "mac": h.mac or "",
                "rdns": h.rdns or "",
                "netbios": h.netbios or "",
                "open_ports": ",".join(map(str, h.open_ports)),
                "service_guess": ",".join(h.service_guess),
                "snmp_sysName": sn.get("sysName") or "",
                "snmp_sysDescr": sn.get("sysDescr") or "",
                "banners": json.dumps([{"kind": b.kind, "data": b.data} for b in h.banners], ensure_ascii=False),
            }
            w.writerow(row)


def save_json(path: str, hosts: list[HostInfo]) -> None:
    def convert(h: HostInfo):
        d = asdict(h)
        d["banners"] = [{"kind": b.kind, "data": b.data} for b in h.banners]
        return d

    with open(path, "w", encoding="utf-8") as f:
        json.dump([convert(h) for h in hosts], f, indent=2, ensure_ascii=False)


def main():
    print("=== Know My Network v2 + SNMP ===")

    if not SNMP_AVAILABLE:
        print("[!] SNMP support not available (install with: pip install pysnmp)")

    detected = detect_cidr_windows_safe() if is_windows() else None
    if detected:
        print(f"Detected network (safe guess): {detected}")
    else:
        print("Could not auto-detect network. Example: 192.168.1.0/24")

    cidr = input("Enter CIDR to scan (press Enter to use detected): ").strip() or detected
    if not cidr:
        print("No CIDR provided.")
        return

    workers_str = input(f"Workers (default {DEFAULT_WORKERS}): ").strip()
    timeout_str = input(f"Timeout seconds (default {DEFAULT_TIMEOUT}): ").strip()

    workers = int(workers_str) if workers_str else DEFAULT_WORKERS
    timeout = float(timeout_str) if timeout_str else DEFAULT_TIMEOUT

    snmp_enabled = True
    if SNMP_AVAILABLE:
        snmp_choice = input("Enable SNMP discovery? (Y/n): ").strip().lower()
        snmp_enabled = (snmp_choice in ("", "y", "yes", "o", "oui"))
    else:
        snmp_enabled = False

    communities = ["public"]
    if snmp_enabled:
        comm = input("SNMP community (default: public). You can separate multiple with commas: ").strip()
        if comm:
            communities = [c.strip() for c in comm.split(",") if c.strip()]

    try:
        hosts = scan_network(cidr, workers, timeout, snmp_enabled, communities)
    except ValueError as e:
        print(f"[!] {e}")
        return

    if not hosts:
        print("[!] No hosts found. Check subnet (/24) and increase timeout if needed.")
        return

    print(f"[+] Found {len(hosts)} hosts.")
    for h in hosts:
        name = h.rdns or h.netbios or "-"
        ports = ",".join(map(str, h.open_ports)) if h.open_ports else "-"
        sn = ""
        if h.snmp and h.snmp.get("sysName"):
            sn = f" SNMP={h.snmp.get('sysName')}"
        print(f"- {h.ip:15}  MAC={h.mac or '-':17}  NAME={name:25}  PORTS={ports}{sn}")

    save_csv("know_my_network_v2_snmp.csv", hosts)
    save_json("know_my_network_v2_snmp.json", hosts)
    print("[+] Saved: know_my_network_v2_snmp.csv, know_my_network_v2_snmp.json")


if __name__ == "__main__":
    main()
