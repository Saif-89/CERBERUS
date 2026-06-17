"""
CERBERUS - Scanner Module v2.0
Full-range port scanner (1-65535) with service detection,
banner grabbing, and device/OS fingerprinting.
"""

import socket
import concurrent.futures
import time
import struct
import re
from dataclasses import dataclass, field
from typing import Optional


# ── Comprehensive port knowledge base ────────────────────────────────────────
# Covers well-known (1-1023), registered (1024-49151), and common dynamic ports

PORT_DB: dict[int, dict] = {
    # ── Web ──────────────────────────────────────────────────────────────────
    80:    {"name": "HTTP",           "category": "web",      "risk": "low"},
    443:   {"name": "HTTPS",          "category": "web",      "risk": "safe"},
    8080:  {"name": "HTTP-Alt",       "category": "web",      "risk": "medium"},
    8443:  {"name": "HTTPS-Alt",      "category": "web",      "risk": "low"},
    8000:  {"name": "HTTP-Dev",       "category": "web",      "risk": "medium"},
    8008:  {"name": "HTTP-Alt2",      "category": "web",      "risk": "medium"},
    8888:  {"name": "HTTP-Proxy",     "category": "web",      "risk": "medium"},
    3000:  {"name": "Node.js/Dev",    "category": "web",      "risk": "medium"},
    5000:  {"name": "Flask/Dev",      "category": "web",      "risk": "medium"},
    4000:  {"name": "Dev-Server",     "category": "web",      "risk": "medium"},
    9000:  {"name": "SonarQube/PHP",  "category": "web",      "risk": "medium"},
    # ── Remote access ────────────────────────────────────────────────────────
    22:    {"name": "SSH",            "category": "remote",   "risk": "medium"},
    23:    {"name": "Telnet",         "category": "remote",   "risk": "critical"},
    3389:  {"name": "RDP",            "category": "remote",   "risk": "high"},
    5900:  {"name": "VNC",            "category": "remote",   "risk": "high"},
    5901:  {"name": "VNC-1",          "category": "remote",   "risk": "high"},
    5902:  {"name": "VNC-2",          "category": "remote",   "risk": "high"},
    4899:  {"name": "Radmin",         "category": "remote",   "risk": "high"},
    # ── File transfer ─────────────────────────────────────────────────────────
    21:    {"name": "FTP",            "category": "transfer",  "risk": "high"},
    20:    {"name": "FTP-Data",       "category": "transfer",  "risk": "high"},
    69:    {"name": "TFTP",           "category": "transfer",  "risk": "high"},
    115:   {"name": "SFTP",           "category": "transfer",  "risk": "low"},
    2049:  {"name": "NFS",            "category": "transfer",  "risk": "high"},
    445:   {"name": "SMB",            "category": "transfer",  "risk": "high"},
    139:   {"name": "NetBIOS-SMB",    "category": "transfer",  "risk": "high"},
    137:   {"name": "NetBIOS-NS",     "category": "network",   "risk": "medium"},
    138:   {"name": "NetBIOS-DGM",    "category": "network",   "risk": "medium"},
    # ── Email ─────────────────────────────────────────────────────────────────
    25:    {"name": "SMTP",           "category": "email",     "risk": "medium"},
    465:   {"name": "SMTPS",          "category": "email",     "risk": "low"},
    587:   {"name": "SMTP-Submit",    "category": "email",     "risk": "low"},
    110:   {"name": "POP3",           "category": "email",     "risk": "medium"},
    995:   {"name": "POP3S",          "category": "email",     "risk": "low"},
    143:   {"name": "IMAP",           "category": "email",     "risk": "medium"},
    993:   {"name": "IMAPS",          "category": "email",     "risk": "low"},
    # ── Databases ────────────────────────────────────────────────────────────
    3306:  {"name": "MySQL",          "category": "database",  "risk": "high"},
    5432:  {"name": "PostgreSQL",     "category": "database",  "risk": "high"},
    27017: {"name": "MongoDB",        "category": "database",  "risk": "high"},
    27018: {"name": "MongoDB-Shard",  "category": "database",  "risk": "high"},
    6379:  {"name": "Redis",          "category": "database",  "risk": "critical"},
    6380:  {"name": "Redis-TLS",      "category": "database",  "risk": "high"},
    1433:  {"name": "MSSQL",          "category": "database",  "risk": "high"},
    1521:  {"name": "Oracle-DB",      "category": "database",  "risk": "high"},
    5984:  {"name": "CouchDB",        "category": "database",  "risk": "high"},
    9200:  {"name": "Elasticsearch",  "category": "database",  "risk": "critical"},
    9300:  {"name": "Elasticsearch-C","category": "database",  "risk": "critical"},
    7474:  {"name": "Neo4j",          "category": "database",  "risk": "high"},
    8086:  {"name": "InfluxDB",       "category": "database",  "risk": "high"},
    5000:  {"name": "SQL-Server",     "category": "database",  "risk": "high"},
    # ── Gaming ───────────────────────────────────────────────────────────────
    25565: {"name": "Minecraft-Java", "category": "gaming",    "risk": "low"},
    25575: {"name": "Minecraft-RCON", "category": "gaming",    "risk": "critical"},
    19132: {"name": "Minecraft-BE",   "category": "gaming",    "risk": "low"},
    27015: {"name": "Steam/Source",   "category": "gaming",    "risk": "low"},
    27016: {"name": "Steam-RCON",     "category": "gaming",    "risk": "high"},
    27017: {"name": "Steam-Master",   "category": "gaming",    "risk": "medium"},
    7777:  {"name": "Unreal/Terraria","category": "gaming",    "risk": "low"},
    7778:  {"name": "Unreal-Query",   "category": "gaming",    "risk": "low"},
    28015: {"name": "Rust",           "category": "gaming",    "risk": "low"},
    28016: {"name": "Rust-RCON",      "category": "gaming",    "risk": "high"},
    2302:  {"name": "ARMA/Bohemia",   "category": "gaming",    "risk": "low"},
    2303:  {"name": "ARMA-Query",     "category": "gaming",    "risk": "low"},
    30120: {"name": "FiveM/GTA",      "category": "gaming",    "risk": "low"},
    30110: {"name": "FiveM-Monitor",  "category": "gaming",    "risk": "medium"},
    64738: {"name": "Mumble",         "category": "gaming",    "risk": "low"},
    9987:  {"name": "TeamSpeak3-UDP", "category": "gaming",    "risk": "low"},
    10011: {"name": "TeamSpeak3-Q",   "category": "gaming",    "risk": "medium"},
    30033: {"name": "TeamSpeak3-FT",  "category": "gaming",    "risk": "medium"},
    6567:  {"name": "Mindustry",      "category": "gaming",    "risk": "low"},
    24642: {"name": "Don't Starve",   "category": "gaming",    "risk": "low"},
    # ── Admin / monitoring ────────────────────────────────────────────────────
    9090:  {"name": "Prometheus/Admin","category": "admin",    "risk": "high"},
    10000: {"name": "Webmin",         "category": "admin",     "risk": "critical"},
    8888:  {"name": "Jupyter",        "category": "admin",     "risk": "critical"},
    8161:  {"name": "ActiveMQ-Web",   "category": "admin",     "risk": "high"},
    15672: {"name": "RabbitMQ-Mgmt",  "category": "admin",     "risk": "high"},
    3001:  {"name": "Grafana",        "category": "admin",     "risk": "medium"},
    9091:  {"name": "Cockpit",        "category": "admin",     "risk": "high"},
    4848:  {"name": "GlassFish-Admin","category": "admin",     "risk": "critical"},
    8009:  {"name": "Tomcat-AJP",     "category": "admin",     "risk": "high"},
    # ── Network services ─────────────────────────────────────────────────────
    53:    {"name": "DNS",            "category": "network",   "risk": "low"},
    67:    {"name": "DHCP-Server",    "category": "network",   "risk": "low"},
    68:    {"name": "DHCP-Client",    "category": "network",   "risk": "low"},
    123:   {"name": "NTP",            "category": "network",   "risk": "low"},
    161:   {"name": "SNMP",           "category": "network",   "risk": "medium"},
    162:   {"name": "SNMP-Trap",      "category": "network",   "risk": "medium"},
    500:   {"name": "IKE/IPSec",      "category": "network",   "risk": "low"},
    514:   {"name": "Syslog",         "category": "network",   "risk": "medium"},
    # ── IoT / Smart devices ───────────────────────────────────────────────────
    1883:  {"name": "MQTT",           "category": "iot",       "risk": "high"},
    8883:  {"name": "MQTT-TLS",       "category": "iot",       "risk": "medium"},
    5683:  {"name": "CoAP",           "category": "iot",       "risk": "medium"},
    1900:  {"name": "UPnP-SSDP",      "category": "iot",       "risk": "medium"},
    5353:  {"name": "mDNS",           "category": "iot",       "risk": "low"},
    49152: {"name": "UPnP-Dynamic",   "category": "iot",       "risk": "medium"},
    # ── Media / streaming ─────────────────────────────────────────────────────
    554:   {"name": "RTSP",           "category": "media",     "risk": "medium"},
    1935:  {"name": "RTMP",           "category": "media",     "risk": "medium"},
    8554:  {"name": "RTSP-Alt",       "category": "media",     "risk": "medium"},
    # ── VPN ──────────────────────────────────────────────────────────────────
    1194:  {"name": "OpenVPN",        "category": "vpn",       "risk": "low"},
    1723:  {"name": "PPTP",           "category": "vpn",       "risk": "medium"},
    4500:  {"name": "IPSec-NAT",      "category": "vpn",       "risk": "low"},
    # ── Printing ─────────────────────────────────────────────────────────────
    9100:  {"name": "RAW-Print",      "category": "print",     "risk": "medium"},
    631:   {"name": "IPP/CUPS",       "category": "print",     "risk": "medium"},
    515:   {"name": "LPD",            "category": "print",     "risk": "medium"},
    # ── Messaging / comms ────────────────────────────────────────────────────
    5222:  {"name": "XMPP-Client",    "category": "messaging", "risk": "low"},
    5269:  {"name": "XMPP-Server",    "category": "messaging", "risk": "medium"},
    6667:  {"name": "IRC",            "category": "messaging", "risk": "medium"},
    # ── Proxy / cache ─────────────────────────────────────────────────────────
    3128:  {"name": "Squid-Proxy",    "category": "proxy",     "risk": "medium"},
    8118:  {"name": "Privoxy",        "category": "proxy",     "risk": "medium"},
    1080:  {"name": "SOCKS5",         "category": "proxy",     "risk": "high"},
    # ── Containers / orchestration ────────────────────────────────────────────
    2375:  {"name": "Docker-HTTP",    "category": "devops",    "risk": "critical"},
    2376:  {"name": "Docker-TLS",     "category": "devops",    "risk": "high"},
    2377:  {"name": "Docker-Swarm",   "category": "devops",    "risk": "high"},
    6443:  {"name": "Kubernetes-API", "category": "devops",    "risk": "critical"},
    10250: {"name": "Kubelet",        "category": "devops",    "risk": "critical"},
    2181:  {"name": "Zookeeper",      "category": "devops",    "risk": "high"},
    9092:  {"name": "Kafka",          "category": "devops",    "risk": "high"},
}

RISK_COLORS = {
    "safe":     "green",
    "low":      "cyan",
    "medium":   "yellow",
    "high":     "red",
    "critical": "bright_red",
}

RISK_ICONS = {
    "safe":     "✅",
    "low":      "🔵",
    "medium":   "🟡",
    "high":     "🔴",
    "critical": "💀",
}

CATEGORY_ICONS = {
    "web":       "🌐",
    "remote":    "🔑",
    "transfer":  "📁",
    "database":  "🗄️",
    "gaming":    "🎮",
    "admin":     "⚙️",
    "network":   "📡",
    "iot":       "📱",
    "media":     "🎬",
    "vpn":       "🔒",
    "print":     "🖨️",
    "messaging": "💬",
    "proxy":     "🔀",
    "devops":    "🐳",
    "email":     "📧",
    "unknown":   "🔌",
}

# Scan mode port ranges
SCAN_MODES = {
    "quick":    list(PORT_DB.keys()),                  # ~100 known ports
    "standard": list(range(1, 1024)) + list(PORT_DB.keys()),  # well-known + custom
    "full":     list(range(1, 65536)),                 # all 65535 ports
    "gaming":   [p for p, v in PORT_DB.items() if v["category"] == "gaming"],
}


# ── Device / OS fingerprinting ────────────────────────────────────────────────

@dataclass
class DeviceProfile:
    device_type: str        # e.g. "Android Smartphone", "Linux Server"
    os_guess: str           # e.g. "Android 10+", "Ubuntu Linux"
    confidence: str         # "High" / "Medium" / "Low"
    icon: str               # emoji
    evidence: list[str]     # reasoning list
    vendor_hint: str = ""   # e.g. "Samsung", "Raspberry Pi Foundation"


def fingerprint_device(open_ports: list, hostname: str | None, banners: dict[int, str]) -> DeviceProfile:
    """
    Heuristic device/OS fingerprinting based on open port combinations,
    hostnames, and service banners.
    """
    port_set = {p.port for p in open_ports}
    evidence  = []
    banner_text = " ".join(str(b) for b in banners.values()).lower()
    host_lower  = (hostname or "").lower()

    # ── Scoring buckets ───────────────────────────────────────────────────────
    scores: dict[str, int] = {
        "android":      0,
        "ios":          0,
        "windows":      0,
        "linux_server": 0,
        "linux_desktop":0,
        "macos":        0,
        "router":       0,
        "iot":          0,
        "game_server":  0,
        "nas":          0,
        "printer":      0,
        "camera":       0,
        "voip":         0,
    }

    # ── Android signals ───────────────────────────────────────────────────────
    if 5555 in port_set:
        scores["android"] += 60
        evidence.append("Port 5555 open (Android ADB debug interface)")
    if 8080 in port_set and not port_set & {22, 80, 443, 3306}:
        scores["android"] += 15
        evidence.append("Port 8080 open without server ports (common on Android)")
    if host_lower and any(k in host_lower for k in ("android", "pixel", "samsung", "huawei", "xiaomi", "oneplus")):
        scores["android"] += 50
        evidence.append(f"Hostname contains Android device keyword: {hostname}")
    if "android" in banner_text:
        scores["android"] += 40
        evidence.append("'Android' found in service banner")

    # ── iOS signals ───────────────────────────────────────────────────────────
    if 62078 in port_set:
        scores["ios"] += 70
        evidence.append("Port 62078 open (Apple iOS lockdownd / iTunes sync)")
    if host_lower and any(k in host_lower for k in ("iphone", "ipad", "ipod")):
        scores["ios"] += 60
        evidence.append(f"Hostname indicates iOS device: {hostname}")
    if {7000, 7001}.intersection(port_set):
        scores["ios"] += 20
        evidence.append("Ports 7000/7001 open (AirPlay — Apple ecosystem)")

    # ── Windows signals ───────────────────────────────────────────────────────
    if 3389 in port_set:
        scores["windows"] += 50
        evidence.append("RDP (3389) open — strong Windows indicator")
    if 445 in port_set:
        scores["windows"] += 30
        evidence.append("SMB (445) open — Windows file sharing")
    if 135 in port_set:
        scores["windows"] += 35
        evidence.append("MS-RPC (135) open — Windows service")
    if 139 in port_set:
        scores["windows"] += 20
        evidence.append("NetBIOS (139) open — Windows networking")
    if host_lower and any(k in host_lower for k in ("windows", "desktop", "workstation", "pc", "win")):
        scores["windows"] += 30
        evidence.append(f"Hostname suggests Windows: {hostname}")
    if "windows" in banner_text or "microsoft" in banner_text:
        scores["windows"] += 30
        evidence.append("Windows/Microsoft found in banner")
    if {1433}.intersection(port_set):
        scores["windows"] += 20
        evidence.append("MSSQL (1433) — Windows/SQL Server stack")

    # ── Linux server signals ──────────────────────────────────────────────────
    if 22 in port_set:
        scores["linux_server"] += 25
        evidence.append("SSH (22) open — common on Linux")
    if {22, 80}.issubset(port_set):
        scores["linux_server"] += 15
        evidence.append("SSH + HTTP combo — typical Linux web server")
    if "ubuntu" in banner_text or "debian" in banner_text or "centos" in banner_text or "fedora" in banner_text:
        scores["linux_server"] += 50
        evidence.append(f"Linux distro identified in banner: {banner_text[:60]}")
    if "nginx" in banner_text:
        scores["linux_server"] += 25
        evidence.append("Nginx detected in banner (common Linux web server)")
    if "apache" in banner_text:
        scores["linux_server"] += 20
        evidence.append("Apache detected in banner")
    if port_set & {3306, 5432, 27017, 6379}:
        scores["linux_server"] += 20
        evidence.append("Open database ports — likely server")
    if "openssh" in banner_text:
        scores["linux_server"] += 20
        evidence.append("OpenSSH detected — Linux/Unix system")

    # ── macOS signals ─────────────────────────────────────────────────────────
    if {548, 5009}.intersection(port_set):
        scores["macos"] += 50
        evidence.append("AFP (548) or AirPlay (5009) open — macOS indicator")
    if {7000, 7001}.intersection(port_set) and 22 in port_set:
        scores["macos"] += 30
        evidence.append("AirPlay + SSH combo — likely macOS")
    if host_lower and any(k in host_lower for k in ("mac", "macbook", "imac", "apple")):
        scores["macos"] += 50
        evidence.append(f"Hostname suggests macOS: {hostname}")
    if "darwin" in banner_text or "macos" in banner_text:
        scores["macos"] += 50
        evidence.append("Darwin/macOS found in banner")

    # ── Router / network device signals ──────────────────────────────────────
    if {80, 443}.issubset(port_set) and not {22, 3306, 25565}.intersection(port_set):
        if {53, 67}.intersection(port_set):
            scores["router"] += 50
            evidence.append("Web UI + DNS/DHCP — classic router fingerprint")
    if 8291 in port_set:
        scores["router"] += 60
        evidence.append("Port 8291 (MikroTik Winbox) — MikroTik router")
    if 8728 in port_set or 8729 in port_set:
        scores["router"] += 55
        evidence.append("Port 8728/8729 (MikroTik API) open")
    if 22 in port_set and {53, 67, 161}.intersection(port_set) and not {3306, 25565}.intersection(port_set):
        scores["router"] += 30
        evidence.append("SSH + DNS/DHCP/SNMP — network device pattern")
    if host_lower and any(k in host_lower for k in ("router", "gateway", "fw", "firewall", "mikrotik", "cisco", "dlink", "tplink", "asus-rt")):
        scores["router"] += 55
        evidence.append(f"Hostname indicates router/firewall: {hostname}")

    # ── NAS signals ───────────────────────────────────────────────────────────
    if {5000, 5001}.intersection(port_set) and {22, 80}.intersection(port_set):
        scores["nas"] += 55
        evidence.append("Ports 5000/5001 + SSH — Synology/QNAP NAS pattern")
    if 111 in port_set and 2049 in port_set:
        scores["nas"] += 40
        evidence.append("RPC + NFS — network storage device")
    if host_lower and any(k in host_lower for k in ("nas", "synology", "qnap", "freenas", "truenas")):
        scores["nas"] += 60
        evidence.append(f"Hostname indicates NAS: {hostname}")
    if 445 in port_set and 22 in port_set and 80 in port_set:
        scores["nas"] += 25
        evidence.append("SMB + SSH + Web — likely NAS or file server")

    # ── Game server signals ───────────────────────────────────────────────────
    gaming_ports_open = port_set & {25565, 25575, 27015, 27016, 28015, 7777, 30120, 19132, 2302}
    if gaming_ports_open:
        scores["game_server"] += 40 + (len(gaming_ports_open) * 15)
        evidence.append(f"Gaming ports open: {sorted(gaming_ports_open)}")
    if 22 in port_set and gaming_ports_open:
        scores["game_server"] += 20
        evidence.append("SSH + gaming ports — dedicated game server")

    # ── IoT signals ───────────────────────────────────────────────────────────
    if 1883 in port_set:
        scores["iot"] += 50
        evidence.append("MQTT (1883) — IoT device or broker")
    if 5683 in port_set:
        scores["iot"] += 45
        evidence.append("CoAP (5683) — IoT protocol detected")
    if 1900 in port_set and not {22, 80, 443}.intersection(port_set):
        scores["iot"] += 30
        evidence.append("UPnP SSDP (1900) without admin ports — IoT/smart device")

    # ── Camera / CCTV signals ─────────────────────────────────────────────────
    if 554 in port_set:
        scores["camera"] += 50
        evidence.append("RTSP (554) — IP camera or DVR/NVR")
    if {554, 80}.issubset(port_set) and not {22, 3306}.intersection(port_set):
        scores["camera"] += 30
        evidence.append("RTSP + HTTP without server ports — IP camera")
    if host_lower and any(k in host_lower for k in ("cam", "camera", "cctv", "dvr", "nvr", "hikvision", "dahua")):
        scores["camera"] += 60
        evidence.append(f"Hostname indicates camera/DVR: {hostname}")

    # ── Printer signals ───────────────────────────────────────────────────────
    if 9100 in port_set:
        scores["printer"] += 60
        evidence.append("RAW print port (9100) — network printer")
    if {515, 631}.intersection(port_set):
        scores["printer"] += 40
        evidence.append("LPD/IPP (515/631) — printer protocol")
    if host_lower and any(k in host_lower for k in ("printer", "print", "hp", "epson", "canon", "brother", "xerox")):
        scores["printer"] += 50
        evidence.append(f"Hostname indicates printer: {hostname}")

    # ── Pick winner ───────────────────────────────────────────────────────────
    if not port_set:
        return DeviceProfile(
            device_type="Unknown / Unreachable",
            os_guess="No open ports detected",
            confidence="Low",
            icon="❓",
            evidence=["No open ports found — target may be offline, firewalled, or using non-standard ports"],
        )

    best = max(scores, key=lambda k: scores[k])
    best_score = scores[best]

    if best_score < 15:
        # Not enough signal — make generic guess from port patterns
        if 22 in port_set or port_set & {80, 443, 3306, 5432}:
            best = "linux_server"; best_score = 20
        else:
            best = "unknown"

    confidence = "High" if best_score >= 60 else ("Medium" if best_score >= 30 else "Low")

    PROFILES = {
        "android": DeviceProfile(
            device_type="Android Smartphone / Tablet",
            os_guess="Android OS",
            confidence=confidence,
            icon="📱",
            evidence=evidence,
            vendor_hint="Likely Android device (Samsung / Xiaomi / Google Pixel etc.)",
        ),
        "ios": DeviceProfile(
            device_type="Apple iPhone / iPad",
            os_guess="iOS / iPadOS",
            confidence=confidence,
            icon="🍎",
            evidence=evidence,
            vendor_hint="Apple Inc.",
        ),
        "windows": DeviceProfile(
            device_type="Windows PC / Server",
            os_guess="Microsoft Windows (Desktop or Server)",
            confidence=confidence,
            icon="🪟",
            evidence=evidence,
            vendor_hint="Microsoft",
        ),
        "linux_server": DeviceProfile(
            device_type="Linux Server",
            os_guess="Linux (Ubuntu / Debian / CentOS / Fedora)",
            confidence=confidence,
            icon="🐧",
            evidence=evidence,
            vendor_hint="Open Source / VPS Provider",
        ),
        "linux_desktop": DeviceProfile(
            device_type="Linux Desktop",
            os_guess="Linux Desktop (Ubuntu / Mint / Fedora)",
            confidence=confidence,
            icon="🖥️",
            evidence=evidence,
        ),
        "macos": DeviceProfile(
            device_type="Apple Mac (Desktop / Laptop)",
            os_guess="macOS",
            confidence=confidence,
            icon="🍏",
            evidence=evidence,
            vendor_hint="Apple Inc.",
        ),
        "router": DeviceProfile(
            device_type="Network Router / Firewall",
            os_guess="Embedded Linux / RouterOS / VxWorks",
            confidence=confidence,
            icon="📡",
            evidence=evidence,
            vendor_hint="Cisco / MikroTik / TP-Link / ASUS / pfSense",
        ),
        "nas": DeviceProfile(
            device_type="NAS / Storage Server",
            os_guess="Synology DSM / QNAP QTS / TrueNAS",
            confidence=confidence,
            icon="💾",
            evidence=evidence,
            vendor_hint="Synology / QNAP / Western Digital",
        ),
        "game_server": DeviceProfile(
            device_type="Dedicated Game Server",
            os_guess="Linux (Ubuntu Server) or Windows Server",
            confidence=confidence,
            icon="🎮",
            evidence=evidence,
            vendor_hint="Game Hosting Provider / Self-hosted",
        ),
        "iot": DeviceProfile(
            device_type="IoT / Smart Home Device",
            os_guess="Embedded Linux / RTOS",
            confidence=confidence,
            icon="🏠",
            evidence=evidence,
            vendor_hint="Various IoT Vendors",
        ),
        "camera": DeviceProfile(
            device_type="IP Camera / DVR / NVR",
            os_guess="Embedded Linux / DVR Firmware",
            confidence=confidence,
            icon="📷",
            evidence=evidence,
            vendor_hint="Hikvision / Dahua / Reolink / Axis",
        ),
        "printer": DeviceProfile(
            device_type="Network Printer / MFP",
            os_guess="Embedded Printer Firmware",
            confidence=confidence,
            icon="🖨️",
            evidence=evidence,
            vendor_hint="HP / Epson / Canon / Brother / Xerox",
        ),
        "voip": DeviceProfile(
            device_type="VoIP Phone / PBX",
            os_guess="Embedded Linux / Asterisk",
            confidence=confidence,
            icon="📞",
            evidence=evidence,
        ),
    }

    profile = PROFILES.get(best, DeviceProfile(
        device_type="Generic Network Device",
        os_guess="Unknown OS",
        confidence="Low",
        icon="🔌",
        evidence=evidence or ["Insufficient signals to fingerprint device type"],
    ))

    if not evidence:
        profile.evidence = [f"Score-based guess from port pattern (score={best_score})"]

    return profile


# ── Port result / scan result dataclasses ─────────────────────────────────────

@dataclass
class PortResult:
    port: int
    state: str          # "open" | "closed" | "filtered"
    service: str
    category: str
    risk_level: str
    banner: Optional[str] = None


@dataclass
class ScanResult:
    target: str
    hostname: Optional[str]
    start_time: float
    end_time: Optional[float] = None
    ports: list[PortResult] = field(default_factory=list)
    device_profile: Optional[DeviceProfile] = None

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.state == "open"]

    @property
    def scan_duration(self) -> float:
        if self.end_time:
            return round(self.end_time - self.start_time, 2)
        return 0.0


# ── Network helpers ───────────────────────────────────────────────────────────

def resolve_hostname(target: str) -> Optional[str]:
    try:
        return socket.gethostbyaddr(target)[0]
    except Exception:
        try:
            return socket.gethostbyname(target)
        except Exception:
            return None


def grab_banner(host: str, port: int, timeout: float = 2.0) -> Optional[str]:
    """Multi-probe banner grabber — tries several payloads per port."""
    probes = {
        # HTTP ports → send a HEAD request
        "http": (
            {80, 8080, 8000, 8008, 8888, 3000, 5000, 9000, 9090, 3001},
            lambda h: f"HEAD / HTTP/1.0\r\nHost: {h}\r\n\r\n".encode()
        ),
        # HTTPS-ish: try plain HEAD anyway (banner before TLS)
        "https_plain": (
            {443, 8443},
            lambda h: f"HEAD / HTTP/1.0\r\nHost: {h}\r\n\r\n".encode()
        ),
        # SSH / FTP / SMTP / others: just listen for banner
        "passive": (
            {22, 21, 25, 110, 143, 587, 3306, 5432, 6379, 27017},
            lambda h: None   # no send — just recv
        ),
    }

    payload = None
    for _, (port_set, builder) in probes.items():
        if port in port_set:
            payload = builder(host)
            break

    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if payload:
                s.sendall(payload)
            try:
                data = s.recv(512)
            except socket.timeout:
                return None
            if not data:
                return None
            text = data.decode("utf-8", errors="replace").strip()
            # Keep only first meaningful line
            first_line = text.split("\n")[0].strip()
            return first_line[:100] if first_line else None
    except Exception:
        return None


def check_port(host: str, port: int, timeout: float) -> PortResult:
    info = PORT_DB.get(port, {
        "name":     f"Unknown",
        "category": "unknown",
        "risk":     "low",
    })

    try:
        with socket.create_connection((host, port), timeout=timeout):
            banner = grab_banner(host, port, timeout=min(timeout, 2.0))
            return PortResult(
                port=port,
                state="open",
                service=info["name"],
                category=info["category"],
                risk_level=info["risk"],
                banner=banner,
            )
    except (socket.timeout, ConnectionRefusedError, OSError):
        return PortResult(
            port=port,
            state="closed",
            service=info["name"],
            category=info["category"],
            risk_level=info["risk"],
        )


# ── Main scan function ────────────────────────────────────────────────────────

def scan_target(
    target: str,
    ports: Optional[list[int]] = None,
    mode: str = "standard",
    max_workers: int = 500,
    timeout: float = 1.0,
    progress_callback=None,
) -> ScanResult:
    """
    Concurrent TCP port scan.

    Args:
        target:            IP or hostname
        ports:             Explicit list of ports (overrides mode)
        mode:              "quick" | "standard" | "full" | "gaming"
        max_workers:       Parallel threads (500 works well for full scan)
        timeout:           Per-port connection timeout in seconds
        progress_callback: Optional callable(completed, total) for live updates
    """
    if ports is None:
        ports = SCAN_MODES.get(mode, SCAN_MODES["standard"])

    hostname = resolve_hostname(target)

    result = ScanResult(
        target=target,
        hostname=hostname,
        start_time=time.time(),
    )

    completed = 0
    total = len(ports)
    banners: dict[int, str] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(check_port, target, port, timeout): port
            for port in ports
        }
        for future in concurrent.futures.as_completed(futures):
            pr = future.result()
            if pr.state == "open":
                result.ports.append(pr)
                if pr.banner:
                    banners[pr.port] = pr.banner
            completed += 1
            if progress_callback:
                progress_callback(completed, total)

    result.end_time = time.time()
    result.ports.sort(key=lambda p: p.port)

    # Device fingerprinting
    result.device_profile = fingerprint_device(result.open_ports, hostname, banners)

    return result
