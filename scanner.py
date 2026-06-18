"""
CERBERUS - Scanner Module v3.1
Full-range TCP scanner with service version detection and device fingerprinting.
"""

import socket
import concurrent.futures
import time
import re
import subprocess
import platform
from dataclasses import dataclass, field
from typing import Optional


# ── Port knowledge base ───────────────────────────────────────────────────────

PORT_DB: dict[int, dict] = {
    80:    {"name":"HTTP",             "cat":"web",      "risk":"low"},
    443:   {"name":"HTTPS",            "cat":"web",      "risk":"safe"},
    8080:  {"name":"HTTP-Alt",         "cat":"web",      "risk":"medium"},
    8443:  {"name":"HTTPS-Alt",        "cat":"web",      "risk":"low"},
    8000:  {"name":"HTTP-Dev",         "cat":"web",      "risk":"medium"},
    8008:  {"name":"HTTP-Alt2",        "cat":"web",      "risk":"medium"},
    3000:  {"name":"Node.js/Dev",      "cat":"web",      "risk":"medium"},
    5000:  {"name":"Flask/Dev",        "cat":"web",      "risk":"medium"},
    4000:  {"name":"Dev-Server",       "cat":"web",      "risk":"medium"},
    9000:  {"name":"SonarQube/PHP-FPM","cat":"web",      "risk":"medium"},
    7070:  {"name":"HTTP-Alt3",        "cat":"web",      "risk":"medium"},
    22:    {"name":"SSH",              "cat":"remote",   "risk":"medium"},
    23:    {"name":"Telnet",           "cat":"remote",   "risk":"critical"},
    3389:  {"name":"RDP",              "cat":"remote",   "risk":"high"},
    5900:  {"name":"VNC",              "cat":"remote",   "risk":"high"},
    5901:  {"name":"VNC-1",            "cat":"remote",   "risk":"high"},
    4899:  {"name":"Radmin",           "cat":"remote",   "risk":"high"},
    21:    {"name":"FTP",              "cat":"transfer", "risk":"high"},
    20:    {"name":"FTP-Data",         "cat":"transfer", "risk":"high"},
    69:    {"name":"TFTP",             "cat":"transfer", "risk":"high"},
    2049:  {"name":"NFS",              "cat":"transfer", "risk":"high"},
    445:   {"name":"SMB",              "cat":"transfer", "risk":"high"},
    139:   {"name":"NetBIOS-SMB",      "cat":"transfer", "risk":"high"},
    137:   {"name":"NetBIOS-NS",       "cat":"network",  "risk":"medium"},
    138:   {"name":"NetBIOS-DGM",      "cat":"network",  "risk":"medium"},
    135:   {"name":"MS-RPC",           "cat":"remote",   "risk":"medium"},
    25:    {"name":"SMTP",             "cat":"email",    "risk":"medium"},
    465:   {"name":"SMTPS",            "cat":"email",    "risk":"low"},
    587:   {"name":"SMTP-Submit",      "cat":"email",    "risk":"low"},
    110:   {"name":"POP3",             "cat":"email",    "risk":"medium"},
    995:   {"name":"POP3S",            "cat":"email",    "risk":"low"},
    143:   {"name":"IMAP",             "cat":"email",    "risk":"medium"},
    993:   {"name":"IMAPS",            "cat":"email",    "risk":"low"},
    3306:  {"name":"MySQL",            "cat":"database", "risk":"high"},
    5432:  {"name":"PostgreSQL",       "cat":"database", "risk":"high"},
    27017: {"name":"MongoDB",          "cat":"database", "risk":"high"},
    6379:  {"name":"Redis",            "cat":"database", "risk":"critical"},
    1433:  {"name":"MSSQL",            "cat":"database", "risk":"high"},
    1521:  {"name":"Oracle-DB",        "cat":"database", "risk":"high"},
    5984:  {"name":"CouchDB",          "cat":"database", "risk":"high"},
    9200:  {"name":"Elasticsearch",    "cat":"database", "risk":"critical"},
    9300:  {"name":"Elasticsearch-C",  "cat":"database", "risk":"critical"},
    7474:  {"name":"Neo4j",            "cat":"database", "risk":"high"},
    8086:  {"name":"InfluxDB",         "cat":"database", "risk":"high"},
    6380:  {"name":"Redis-TLS",        "cat":"database", "risk":"high"},
    25565: {"name":"Minecraft-Java",   "cat":"gaming",   "risk":"low"},
    25575: {"name":"Minecraft-RCON",   "cat":"gaming",   "risk":"critical"},
    19132: {"name":"Minecraft-BE",     "cat":"gaming",   "risk":"low"},
    27015: {"name":"Steam/Source",     "cat":"gaming",   "risk":"low"},
    27016: {"name":"Steam-RCON",       "cat":"gaming",   "risk":"high"},
    7777:  {"name":"Unreal/Terraria",  "cat":"gaming",   "risk":"low"},
    28015: {"name":"Rust",             "cat":"gaming",   "risk":"low"},
    28016: {"name":"Rust-RCON",        "cat":"gaming",   "risk":"high"},
    2302:  {"name":"ARMA/Bohemia",     "cat":"gaming",   "risk":"low"},
    30120: {"name":"FiveM/GTA",        "cat":"gaming",   "risk":"low"},
    64738: {"name":"Mumble",           "cat":"gaming",   "risk":"low"},
    10011: {"name":"TeamSpeak3-Query", "cat":"gaming",   "risk":"medium"},
    30033: {"name":"TeamSpeak3-FT",    "cat":"gaming",   "risk":"medium"},
    9090:  {"name":"Prometheus/Admin", "cat":"admin",    "risk":"high"},
    10000: {"name":"Webmin",           "cat":"admin",    "risk":"critical"},
    8888:  {"name":"Jupyter",          "cat":"admin",    "risk":"critical"},
    15672: {"name":"RabbitMQ-Mgmt",    "cat":"admin",    "risk":"high"},
    3001:  {"name":"Grafana",          "cat":"admin",    "risk":"medium"},
    9091:  {"name":"Cockpit",          "cat":"admin",    "risk":"high"},
    8009:  {"name":"Tomcat-AJP",       "cat":"admin",    "risk":"high"},
    53:    {"name":"DNS",              "cat":"network",  "risk":"low"},
    123:   {"name":"NTP",              "cat":"network",  "risk":"low"},
    161:   {"name":"SNMP",             "cat":"network",  "risk":"medium"},
    514:   {"name":"Syslog",           "cat":"network",  "risk":"medium"},
    8291:  {"name":"Winbox-MikroTik",  "cat":"network",  "risk":"high"},
    8728:  {"name":"MikroTik-API",     "cat":"network",  "risk":"high"},
    389:   {"name":"LDAP",             "cat":"network",  "risk":"medium"},
    636:   {"name":"LDAPS",            "cat":"network",  "risk":"low"},
    # ── Mobile / Apple device ports ──────────────────────────────────────────
    5555:  {"name":"Android-ADB",      "cat":"mobile",   "risk":"critical"},
    62078: {"name":"iOS-Lockdownd",    "cat":"mobile",   "risk":"medium"},
    62079: {"name":"iOS-Sync",         "cat":"mobile",   "risk":"medium"},
    27042: {"name":"Frida-Server",     "cat":"mobile",   "risk":"critical"},
    1234:  {"name":"LLDB-Debug",       "cat":"mobile",   "risk":"high"},
    7000:  {"name":"AirPlay-Video",    "cat":"mobile",   "risk":"low"},
    7001:  {"name":"AirPlay-Control",  "cat":"mobile",   "risk":"low"},
    7100:  {"name":"AirPlay-Mirror",   "cat":"mobile",   "risk":"low"},
    5353:  {"name":"mDNS/Bonjour",     "cat":"mobile",   "risk":"low"},
    49152: {"name":"UPnP-Dynamic",     "cat":"iot",      "risk":"medium"},
    49153: {"name":"UPnP-Dynamic-2",   "cat":"iot",      "risk":"medium"},
    548:   {"name":"AFP",              "cat":"transfer", "risk":"medium"},
    3689:  {"name":"DAAP/iTunes",      "cat":"mobile",   "risk":"low"},
    9:     {"name":"Wake-on-LAN",      "cat":"network",  "risk":"low"},
    # ── IoT ──────────────────────────────────────────────────────────────────
    1883:  {"name":"MQTT",             "cat":"iot",      "risk":"high"},
    8883:  {"name":"MQTT-TLS",         "cat":"iot",      "risk":"medium"},
    5683:  {"name":"CoAP",             "cat":"iot",      "risk":"medium"},
    1900:  {"name":"UPnP-SSDP",        "cat":"iot",      "risk":"medium"},
    # ── Media ────────────────────────────────────────────────────────────────
    554:   {"name":"RTSP",             "cat":"media",    "risk":"medium"},
    1935:  {"name":"RTMP",             "cat":"media",    "risk":"medium"},
    8554:  {"name":"RTSP-Alt",         "cat":"media",    "risk":"medium"},
    # ── VPN ──────────────────────────────────────────────────────────────────
    1194:  {"name":"OpenVPN",          "cat":"vpn",      "risk":"low"},
    1723:  {"name":"PPTP",             "cat":"vpn",      "risk":"medium"},
    # ── Print ────────────────────────────────────────────────────────────────
    9100:  {"name":"RAW-Print",        "cat":"print",    "risk":"medium"},
    631:   {"name":"IPP/CUPS",         "cat":"print",    "risk":"medium"},
    515:   {"name":"LPD",              "cat":"print",    "risk":"medium"},
    # ── DevOps ───────────────────────────────────────────────────────────────
    2375:  {"name":"Docker-HTTP",      "cat":"devops",   "risk":"critical"},
    2376:  {"name":"Docker-TLS",       "cat":"devops",   "risk":"high"},
    6443:  {"name":"Kubernetes-API",   "cat":"devops",   "risk":"critical"},
    10250: {"name":"Kubelet",          "cat":"devops",   "risk":"critical"},
    2181:  {"name":"Zookeeper",        "cat":"devops",   "risk":"high"},
    9092:  {"name":"Kafka",            "cat":"devops",   "risk":"high"},
    # ── Messaging ────────────────────────────────────────────────────────────
    5222:  {"name":"XMPP-Client",      "cat":"messaging","risk":"low"},
    6667:  {"name":"IRC",              "cat":"messaging","risk":"medium"},
    # ── Proxy ────────────────────────────────────────────────────────────────
    3128:  {"name":"Squid-Proxy",      "cat":"proxy",    "risk":"medium"},
    1080:  {"name":"SOCKS5",           "cat":"proxy",    "risk":"high"},
}

RISK_ICONS = {
    "safe":"✅","low":"🔵","medium":"🟡","high":"🔴","critical":"💀",
}
CATEGORY_ICONS = {
    "web":"🌐","remote":"🔑","transfer":"📁","database":"🗄️","gaming":"🎮",
    "admin":"⚙️","network":"📡","iot":"📱","mobile":"📱","media":"🎬",
    "vpn":"🔒","print":"🖨️","messaging":"💬","proxy":"🔀","devops":"🐳","email":"📧","unknown":"🔌",
}

SCAN_MODES = {
    "quick":    sorted(PORT_DB.keys()),
    "standard": sorted(set(list(range(1, 10001)) + list(PORT_DB.keys()))),
    "full":     list(range(1, 65536)),
    "gaming":   [p for p, v in PORT_DB.items() if v["cat"] == "gaming"],
}


# ── Banner grabbing ───────────────────────────────────────────────────────────

HTTP_PORTS = {80,8080,8000,8008,3000,5000,9000,9090,3001,8888,7070,4000}

def grab_banner(host: str, port: int, timeout: float = 2.0) -> Optional[str]:
    probe = None
    if port in HTTP_PORTS:
        probe = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if probe:
                s.sendall(probe)
            try:
                data = s.recv(1024)
            except socket.timeout:
                return None
            if not data:
                return None
            text = data.decode("utf-8", errors="replace").strip()
            lines = [l.strip() for l in text.splitlines() if l.strip()]
            for line in lines:
                if line.lower().startswith("server:"):
                    return line[7:].strip()[:120]
            return lines[0][:120] if lines else None
    except Exception:
        return None


VERSION_RE = re.compile(
    r"(openssh[\s_/][\d.p]+|nginx[\s/][\d.]+|apache[\s/][\d.]+|"
    r"openssl[\s/][\d.a-z]+|microsoft-iis[\s/][\d.]+|vsftpd[\s/][\d.]+|"
    r"proftpd[\s/][\d.]+|exim[\s/][\d.]+|mysql[\s/][\d.]+|"
    r"mariadb[\s/][\d.]+|redis[\s/][\d.]+|mongodb[\s/][\d.]+|"
    r"postgresql[\s/][\d.]+|tomcat[\s/][\d.]+|lighttpd[\s/][\d.]+|"
    r"php[\s/][\d.]+|python[\s/][\d.]+)",
    re.IGNORECASE,
)

def extract_version(banner: Optional[str]) -> Optional[str]:
    if not banner:
        return None
    m = VERSION_RE.search(banner)
    return m.group(0).strip() if m else None


# ── TTL / ping fingerprint ────────────────────────────────────────────────────

def get_ttl(host: str) -> Optional[int]:
    try:
        param = "-n" if platform.system().lower() == "windows" else "-c"
        out = subprocess.check_output(
            ["ping", param, "1", "-W", "1", host],
            stderr=subprocess.DEVNULL, timeout=3
        ).decode()
        m = re.search(r"ttl[=\s](\d+)", out, re.IGNORECASE)
        return int(m.group(1)) if m else None
    except Exception:
        return None

def ttl_os_hint(ttl: Optional[int]) -> str:
    if ttl is None:        return "unknown"
    if   ttl <= 64:        return "linux_android_ios_macos"
    elif ttl <= 128:       return "windows"
    else:                  return "network_device"


# ── Device fingerprinting ─────────────────────────────────────────────────────

@dataclass
class DeviceProfile:
    device_type:  str
    os_guess:     str
    confidence:   str
    icon:         str
    evidence:     list[str]
    vendor_hint:  str = ""
    ttl:          Optional[int] = None


def fingerprint_device(
    open_ports: list,
    hostname: Optional[str],
    banners: dict[int, str],
    versions: dict[int, str],
    ttl: Optional[int] = None,
) -> DeviceProfile:

    port_set   = {p.port for p in open_ports}
    blob       = " ".join(str(b) for b in banners.values()).lower()
    host       = (hostname or "").lower()
    ttl_hint   = ttl_os_hint(ttl)
    evidence   = []

    if ttl is not None:
        evidence.append(f"Ping TTL={ttl} → hints at {ttl_hint.replace('_',' ')}")

    scores: dict[str, int] = {
        "android":0,"ios":0,"windows":0,"linux_server":0,
        "macos":0,"router":0,"nas":0,"game_server":0,
        "iot":0,"camera":0,"printer":0,"linux_desktop":0,
    }

    # ── TTL pre-score ─────────────────────────────────────────────────────────
    if ttl_hint == "windows":
        scores["windows"] += 15
    elif ttl_hint == "network_device":
        scores["router"] += 15

    # ══════════════════════════════════════════════════════════════════════════
    # ANDROID detection — comprehensive
    # ══════════════════════════════════════════════════════════════════════════
    if 5555 in port_set:
        scores["android"] += 90
        evidence.append("🔑 Port 5555 open — Android Debug Bridge (ADB over network)")

    if 27042 in port_set:
        scores["android"] += 70
        evidence.append("⚠️  Port 27042 — Frida instrumentation server (rooted Android)")

    # Android hostname patterns
    ANDROID_BRANDS = (
        "android","pixel","nexus","samsung","galaxy","sm-","huawei","honor",
        "xiaomi","redmi","poco","oneplus","oppo","realme","vivo","motorola",
        "moto","nokia","zte","lenovo","lg-","htc","sony","xperia","infinix",
        "tecno","itel","wiko",
    )
    if any(k in host for k in ANDROID_BRANDS):
        scores["android"] += 75
        evidence.append(f"📛 Hostname matches Android device brand: '{hostname}'")

    if "android" in blob:
        scores["android"] += 60
        evidence.append("📋 'Android' string found in service banner")

    # Android typically opens random high ports for ADB and peer-to-peer
    # but has NO standard server ports open
    server_ports = {22,80,443,21,3306,5432,25565,27015,9200,2375}
    if 8080 in port_set and not port_set & server_ports:
        scores["android"] += 20
        evidence.append("Port 8080 without any server ports — common Android pattern")

    # Android Cast / Miracast
    if {7236,7250}.intersection(port_set):
        scores["android"] += 30
        evidence.append("Port 7236/7250 — Miracast Wi-Fi Display (Android)")

    # Android mDNS service names (parsed from hostname)
    if any(k in host for k in ("_androidtvremote","_adb","_androidwifidirect")):
        scores["android"] += 80
        evidence.append(f"mDNS service name indicates Android: {hostname}")

    # Very few ports + no server fingerprint = mobile device
    if len(port_set) <= 3 and not port_set & server_ports:
        scores["android"] += 10
        evidence.append("Very few open ports — consistent with mobile device")

    # ══════════════════════════════════════════════════════════════════════════
    # iOS detection
    # ══════════════════════════════════════════════════════════════════════════
    if 62078 in port_set:
        scores["ios"] += 95
        evidence.append("🍎 Port 62078 — Apple iOS lockdownd (iTunes/device sync service)")

    if 62079 in port_set:
        scores["ios"] += 50
        evidence.append("Port 62079 — Apple iOS secondary sync port")

    IOS_HOSTNAMES = ("iphone","ipad","ipod","apple-iphone","apple-ipad",
                     "iphone-of","ipad-of","my-iphone","my-ipad")
    if any(k in host for k in IOS_HOSTNAMES):
        scores["ios"] += 85
        evidence.append(f"📛 Hostname clearly indicates iOS device: '{hostname}'")

    # AirPlay without SSH/server → likely Apple mobile or Apple TV
    if {7000,7001}.intersection(port_set) and not port_set & {22,3306,25565}:
        scores["ios"] += 35
        evidence.append("AirPlay ports (7000/7001) without server ports — Apple device")

    if 3689 in port_set:
        scores["ios"] += 25
        evidence.append("Port 3689 — DAAP/iTunes sharing (Apple ecosystem)")

    if "iphone" in blob or "ipad" in blob or "apple" in blob:
        scores["ios"] += 50
        evidence.append("Apple device identifier in banner")

    # ══════════════════════════════════════════════════════════════════════════
    # Windows
    # ══════════════════════════════════════════════════════════════════════════
    if 3389 in port_set:
        scores["windows"] += 55
        evidence.append("RDP (3389) — strong Windows indicator")
    if 445 in port_set:
        scores["windows"] += 35
        evidence.append("SMB (445) — Windows file sharing")
    if 135 in port_set:
        scores["windows"] += 30
        evidence.append("MS-RPC (135) — Windows DCOM")
    if 139 in port_set:
        scores["windows"] += 20
        evidence.append("NetBIOS (139) — Windows networking")
    if any(k in blob for k in ("windows","microsoft","iis")):
        scores["windows"] += 35
        evidence.append("Windows/Microsoft identifier in banner")
    if 1433 in port_set:
        scores["windows"] += 20
        evidence.append("MSSQL (1433) — common on Windows")
    if any(k in host for k in ("windows","win-","desktop","workstation","pc-","msft")):
        scores["windows"] += 30
        evidence.append(f"Hostname suggests Windows: '{hostname}'")

    # ══════════════════════════════════════════════════════════════════════════
    # Linux server
    # ══════════════════════════════════════════════════════════════════════════
    if 22 in port_set:
        scores["linux_server"] += 20
        evidence.append("SSH (22) — common on Linux/Unix")
    if any(k in blob for k in ("ubuntu","debian","centos","fedora","rhel","kali")):
        scores["linux_server"] += 55
        evidence.append("Linux distro name found in banner")
    if "openssh" in blob:
        scores["linux_server"] += 30
        evidence.append("OpenSSH in banner — Linux/Unix")
    if "nginx" in blob:
        scores["linux_server"] += 25
        evidence.append("nginx in banner")
    if "apache" in blob:
        scores["linux_server"] += 20
        evidence.append("Apache in banner")
    if port_set & {3306,5432,27017,6379,9200}:
        scores["linux_server"] += 20
        evidence.append("Database port(s) open — likely server")

    # ══════════════════════════════════════════════════════════════════════════
    # macOS
    # ══════════════════════════════════════════════════════════════════════════
    if 548 in port_set:
        scores["macos"] += 50
        evidence.append("AFP (548) — macOS file sharing")
    if {7000,7001}.intersection(port_set) and 22 in port_set:
        scores["macos"] += 35
        evidence.append("AirPlay + SSH — likely macOS")
    if any(k in host for k in ("mac","macbook","imac","mbp","mac-mini","apple-")):
        scores["macos"] += 60
        evidence.append(f"Hostname suggests macOS: '{hostname}'")
    if "darwin" in blob or "macos" in blob:
        scores["macos"] += 55
        evidence.append("Darwin/macOS in banner")

    # ══════════════════════════════════════════════════════════════════════════
    # Router / network gear
    # ══════════════════════════════════════════════════════════════════════════
    if 8291 in port_set:
        scores["router"] += 80
        evidence.append("Port 8291 — MikroTik Winbox")
    if {8728,8729}.intersection(port_set):
        scores["router"] += 65
        evidence.append("Port 8728/8729 — MikroTik API")
    if {53,67}.intersection(port_set) and {80,443}.intersection(port_set) and not port_set & {22,3306,25565}:
        scores["router"] += 50
        evidence.append("DNS/DHCP + Web UI without server ports — router/AP")
    if any(k in host for k in ("router","gateway","gw","fw","firewall","mikrotik",
                                "cisco","dlink","tplink","asus-rt","netgear","ubiquiti","ap-")):
        scores["router"] += 65
        evidence.append(f"Hostname indicates router/gateway: '{hostname}'")
    if ttl_hint == "network_device" and {80,443}.intersection(port_set):
        scores["router"] += 25
        evidence.append("TTL=255 + web UI — network device")

    # ══════════════════════════════════════════════════════════════════════════
    # NAS
    # ══════════════════════════════════════════════════════════════════════════
    if {5000,5001}.intersection(port_set) and {22,80}.intersection(port_set):
        scores["nas"] += 65
        evidence.append("Ports 5000/5001 + SSH/HTTP — Synology/QNAP NAS")
    if 2049 in port_set:
        scores["nas"] += 40
        evidence.append("NFS (2049) — network storage")
    if any(k in host for k in ("nas","synology","qnap","freenas","truenas","ds")):
        scores["nas"] += 70
        evidence.append(f"Hostname indicates NAS: '{hostname}'")

    # ══════════════════════════════════════════════════════════════════════════
    # Game server
    # ══════════════════════════════════════════════════════════════════════════
    gaming_open = port_set & {25565,25575,27015,28015,7777,30120,2302,19132,10011}
    if gaming_open:
        scores["game_server"] += 35 + len(gaming_open) * 15
        evidence.append(f"Gaming port(s) open: {sorted(gaming_open)}")
    if gaming_open and 22 in port_set:
        scores["game_server"] += 20
        evidence.append("SSH + gaming ports — dedicated game server")

    # ══════════════════════════════════════════════════════════════════════════
    # IP Camera / DVR
    # ══════════════════════════════════════════════════════════════════════════
    if 554 in port_set:
        scores["camera"] += 55
        evidence.append("RTSP (554) — IP camera or DVR/NVR")
    if any(k in host for k in ("cam","camera","cctv","dvr","nvr","hikvision","dahua","reolink")):
        scores["camera"] += 70
        evidence.append(f"Hostname indicates camera/DVR: '{hostname}'")

    # ══════════════════════════════════════════════════════════════════════════
    # Printer
    # ══════════════════════════════════════════════════════════════════════════
    if 9100 in port_set:
        scores["printer"] += 70
        evidence.append("RAW print port (9100) — network printer")
    if {515,631}.intersection(port_set):
        scores["printer"] += 40
        evidence.append("LPD/IPP — printer protocols")
    if any(k in host for k in ("printer","print","hp","epson","canon","brother","xerox","ricoh")):
        scores["printer"] += 60
        evidence.append(f"Hostname indicates printer: '{hostname}'")

    # ══════════════════════════════════════════════════════════════════════════
    # IoT generic
    # ══════════════════════════════════════════════════════════════════════════
    if 1883 in port_set:
        scores["iot"] += 55
        evidence.append("MQTT (1883) — IoT broker/device")
    if 5683 in port_set:
        scores["iot"] += 50
        evidence.append("CoAP (5683) — IoT constrained protocol")

    # ══════════════════════════════════════════════════════════════════════════
    # Pick winner
    # ══════════════════════════════════════════════════════════════════════════
    if not port_set:
        return DeviceProfile(
            device_type="No Open Ports Detected",
            os_guess="Cannot determine — firewall may be dropping all packets",
            confidence="None",
            icon="❓",
            evidence=[
                "Zero open TCP ports detected.",
                "• Target may be firewalled (DROP, not REJECT)",
                "• Device may be offline",
                "• Try: --mode full --timeout 3.0 for a complete sweep",
                f"• TTL={ttl} ({ttl_hint})" if ttl else "• Host did not respond to ICMP ping either",
            ],
            ttl=ttl,
        )

    best       = max(scores, key=lambda k: scores[k])
    best_score = scores[best]
    confidence = "High" if best_score >= 70 else ("Medium" if best_score >= 35 else "Low")

    # Fallback if nothing scored well
    if best_score < 20:
        if ttl_hint == "windows":
            best, confidence = "windows", "Low"
        elif 22 in port_set:
            best, confidence = "linux_server", "Low"
        else:
            return DeviceProfile(
                device_type="Unknown Network Device",
                os_guess="Insufficient signals to fingerprint",
                confidence="Low", icon="🔌",
                evidence=evidence or ["Not enough open ports/banners to fingerprint device type"],
                ttl=ttl,
            )

    PROFILES = {
        "android":      ("Android Smartphone / Tablet",       "Android OS",                              "📱", "Samsung / Xiaomi / Google Pixel / Huawei etc."),
        "ios":          ("Apple iPhone / iPad",               "iOS / iPadOS",                            "🍎", "Apple Inc."),
        "windows":      ("Windows PC / Server",               "Microsoft Windows (Desktop or Server)",   "🪟", "Microsoft"),
        "linux_server": ("Linux Server",                      "Linux (Ubuntu / Debian / CentOS / RHEL)", "🐧", "VPS / Bare Metal / Cloud"),
        "linux_desktop":("Linux Desktop",                     "Linux Desktop (Ubuntu / Mint / Fedora)",  "🖥️", "Open Source"),
        "macos":        ("Apple Mac (Desktop / Laptop)",      "macOS",                                   "🍏", "Apple Inc."),
        "router":       ("Network Router / Firewall / AP",    "RouterOS / Embedded Linux / VxWorks",     "📡", "Cisco / MikroTik / TP-Link / Ubiquiti"),
        "nas":          ("NAS / Network Storage Device",      "Synology DSM / QNAP QTS / TrueNAS",      "💾", "Synology / QNAP / Western Digital"),
        "game_server":  ("Dedicated Game Server",             "Linux Server or Windows Server",          "🎮", "Game Hosting / Self-hosted"),
        "iot":          ("IoT / Smart Home Device",           "Embedded Linux / RTOS",                   "🏠", "Various IoT Vendors"),
        "camera":       ("IP Camera / DVR / NVR",             "Embedded DVR Firmware",                   "📷", "Hikvision / Dahua / Reolink / Axis"),
        "printer":      ("Network Printer / MFP",             "Embedded Printer Firmware",               "🖨️", "HP / Epson / Canon / Brother"),
    }

    dt, os_g, icon, vendor = PROFILES.get(best, ("Generic Device","Unknown OS","🔌",""))
    return DeviceProfile(
        device_type=dt, os_guess=os_g, confidence=confidence,
        icon=icon, evidence=[e for e in evidence if e][:12],
        vendor_hint=vendor, ttl=ttl,
    )


# ── Data classes ──────────────────────────────────────────────────────────────

@dataclass
class PortResult:
    port:       int
    state:      str
    service:    str
    category:   str
    risk_level: str
    banner:     Optional[str] = None
    version:    Optional[str] = None


@dataclass
class ScanResult:
    target:         str
    hostname:       Optional[str]
    start_time:     float
    end_time:       Optional[float]         = None
    ports:          list[PortResult]        = field(default_factory=list)
    device_profile: Optional[DeviceProfile] = None
    ttl:            Optional[int]           = None
    total_probed:   int                     = 0

    @property
    def open_ports(self):
        return [p for p in self.ports if p.state == "open"]

    @property
    def scan_duration(self):
        return round((self.end_time or time.time()) - self.start_time, 1)


# ── Helpers ───────────────────────────────────────────────────────────────────

def resolve_hostname(target: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(target)[0]
    except Exception:
        try:
            return socket.gethostbyname(target)
        except Exception:
            return None


def check_port(host: str, port: int, timeout: float) -> Optional[PortResult]:
    info = PORT_DB.get(port, {"name":"Unknown","cat":"unknown","risk":"low"})
    try:
        with socket.create_connection((host, port), timeout=timeout):
            banner  = grab_banner(host, port, timeout=min(timeout * 1.5, 3.0))
            version = extract_version(banner)
            return PortResult(
                port=port, state="open",
                service=info["name"], category=info["cat"], risk_level=info["risk"],
                banner=banner, version=version,
            )
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def scan_target(
    target: str,
    ports: Optional[list[int]] = None,
    mode: str = "standard",
    max_workers: int = 1000,
    timeout: float = 1.0,
    progress_callback=None,
) -> ScanResult:
    if ports is None:
        ports = SCAN_MODES.get(mode, SCAN_MODES["standard"])

    hostname = resolve_hostname(target)
    ttl      = get_ttl(target)

    result = ScanResult(
        target=target, hostname=hostname,
        start_time=time.time(), ttl=ttl, total_probed=len(ports),
    )

    banners:  dict[int, str] = {}
    versions: dict[int, str] = {}
    done = 0
    all_open: list[PortResult] = []

    BATCH = 5000
    for i in range(0, len(ports), BATCH):
        batch = ports[i: i + BATCH]
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, len(batch))) as ex:
            futs = {ex.submit(check_port, target, p, timeout): p for p in batch}
            for fut in concurrent.futures.as_completed(futs):
                pr = fut.result()
                if pr is not None:
                    all_open.append(pr)
                    if pr.banner:  banners[pr.port]  = pr.banner
                    if pr.version: versions[pr.port] = pr.version
                done += 1
                if progress_callback:
                    progress_callback(done, len(ports))

    all_open.sort(key=lambda p: p.port)
    result.ports    = all_open
    result.end_time = time.time()
    result.device_profile = fingerprint_device(all_open, hostname, banners, versions, ttl)
    return result
