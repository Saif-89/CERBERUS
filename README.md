# ⚔ CERBERUS v3.1 — Guardian of Gaming Realms

> **Authorized Gaming Infrastructure Security Assessment Tool**

```
        /\___/\       /\___/\       /\___/\
       ( o   o )     ( o   o )     ( o   o )
       (  =^=  )     (  =^=  )     (  =^=  )
        )     (       )     (       )     (
       ( (   ) )     ( (   ) )     ( (   ) )
      (__(   )__)   (__(   )__)   (__(   )__)
         |   |         |   |         |   |
          \_/           \_/           \_/
            \____________|____________/
                         |
                    _____|_____
                   /           \
                  /   CERBERUS  \
                 /_______________\
```

---

##  Overview

**CERBERUS** is a Linux-based cybersecurity tool for **authorized** reconnaissance and security assessments of gaming infrastructure, servers, and network devices. It performs full TCP port scanning, device fingerprinting, CVE vulnerability matching, and generates professional HTML reports.

---

##  Features

| Feature | Details |
|---------|---------|
| 🔍 **Full Port Scanning** | 1–65,535 TCP ports, 800 parallel threads, batched |
| 📱 **Device Fingerprinting** | Android, iOS, Windows, Linux, Router, NAS, Camera, Printer, IoT |
| 🛡️ **CVE Intelligence** | 50+ CVEs matched per service with CVSS scores and patch steps |
| 📊 **HTML Dashboard** | 4-chart Bootstrap dashboard with per-port CVE accordion |
| ⚠️ **Risk Scoring** | 11-rule engine → 0–100 score + threat level |
| 🎮 **Gaming Focus** | Minecraft, Steam, Rust, ARMA, FiveM, TeamSpeak |

---

## Quick Start

```bash
git clone https://github.com/yourusername/cerberus.git
cd cerberus
pip install -r requirements.txt
```

### Run a scan

```bash
# Standard scan — 1-10,000 ports + all known service ports (~10,100 total)
python cerberus.py 192.168.1.10

# Full scan — all 65,535 TCP ports (recommended for phones/unknown devices)
python cerberus.py 192.168.1.10 --mode full

# Phones and slow targets — increase timeout
python cerberus.py 192.168.1.55 --mode full --timeout 2.5

# Quick scan — known ports only (~120 ports, fastest)
python cerberus.py 192.168.1.10 --mode quick

# Gaming ports only
python cerberus.py 192.168.1.10 --mode gaming

# Specific ports
python cerberus.py 192.168.1.10 --ports 22 80 443 5555 62078
```

### View the report

```bash
xdg-open reports/<target>_<timestamp>.html   # Linux
open     reports/<target>_<timestamp>.html   # macOS
```

---

## 🔍 Scan Modes

| Mode | Ports Scanned | Time (LAN) | Use When |
|------|--------------|------------|----------|
| `quick` | ~120 known ports | ~2s | Quick recon |
| `standard` | 1–10,000 + known (~10,100) | ~15s | Default |
| `full` | 1–65,535 | ~60–180s | Thorough / phones |
| `gaming` | Gaming ports only | <1s | Game server focus |

> **Tip for phones:** Always use `--mode full --timeout 2.5`. Phones use non-standard ports that aren't in the quick list.

---

## Device Fingerprinting

CERBERUS identifies device type from port patterns, TTL, banners, and hostnames:

| Device | Key Detection Signals |
|--------|----------------------|
| 📱 **Android** | Port 5555 (ADB), port 27042 (Frida), hostname brand names, 'Android' in banner |
| 🍎 **iPhone/iPad** | Port 62078 (lockdownd), port 3689 (iTunes), hostname contains 'iphone'/'ipad' |
| 🪟 **Windows** | RDP (3389), SMB (445), MS-RPC (135), NetBIOS (139), TTL=128 |
| 🐧 **Linux Server** | SSH + nginx/Apache banners, database ports, OpenSSH in banner |
| 🍏 **macOS** | AFP (548), AirPlay (7000/7001) + SSH, hostname 'mac'/'macbook' |
| 📡 **Router/AP** | DNS/DHCP + Web UI, MikroTik ports (8291, 8728), TTL=255 |
| 💾 **NAS** | Ports 5000/5001 + SMB + SSH, NFS (2049), hostname 'synology'/'qnap' |
| 🎮 **Game Server** | Gaming port combinations + SSH |
| 📷 **IP Camera** | RTSP (554), hostname contains 'cam'/'dvr'/'hikvision' |
| 🖨️ **Printer** | RAW print (9100), IPP/CUPS (631), LPD (515) |
| 🏠 **IoT Device** | MQTT (1883), CoAP (5683) |

---

## CVE Intelligence

CERBERUS matches detected services to **50+ curated CVEs** from the NVD database, sorted by CVSS score:

| Service | Notable CVEs Tracked |
|---------|----------------------|
| OpenSSH | CVE-2024-6387 (regreSSHion RCE), CVE-2023-38408 |
| Apache | CVE-2021-41773 (path traversal RCE), CVE-2023-25690 |
| nginx | CVE-2021-23017 (DNS RCE) |
| Redis | CVE-2022-0543 (Lua sandbox escape CVSS 10.0) |
| MySQL | CVE-2012-2122, CVE-2023-21980 |
| SMB | CVE-2017-0144 (EternalBlue), CVE-2020-0796 (SMBGhost) |
| RDP | CVE-2019-0708 (BlueKeep), CVE-2023-35352 |
| Webmin | CVE-2019-15107 (backdoor RCE CVSS 10.0) |
| Minecraft | CVE-2021-44228 (Log4Shell CVSS 10.0) |
| Docker | CVE-2024-21626 (container escape) |
| PHP | CVE-2024-4577 (CGI RCE CVSS 9.8) |
| Tomcat | CVE-2025-24813 (partial PUT RCE CVSS 9.8) |
| Android ADB | ADB-NOAUTH (unauthenticated shell CVSS 10.0) |
| ... | 40+ more |

---

## ⚠️ Risk Scoring

| Score | Level | Meaning |
|-------|-------|---------|
| 0–15 | 🛡️ SECURE | Minimal attack surface |
| 16–30 | 🔵 LOW | Minor hardening needed |
| 31–55 | ⚠️ MEDIUM | Review recommended |
| 56–75 | 🔴 HIGH | Act soon |
| 76–100 | 💀 CRITICAL | Immediate action required |

---

## 📁 Project Structure

```
CERBERUS/
├── cerberus.py          # CLI entry point, Rich terminal UI
├── scanner.py           # Full-range port scanner, device fingerprinting, TTL
├── risk_engine.py       # 11-rule risk scoring engine
├── cve_database.py      # 50+ CVE entries + NVD live lookup
├── report_generator.py  # HTML dashboard (Bootstrap + Chart.js)
├── assets/
│   └── cerberus_logo.txt
├── reports/             # Generated HTML reports (auto-created)
├── requirements.txt
└── README.md
```

---

##  Tech Stack

| Layer | Technology |
|-------|-----------|
| Language | Python 3.10+ |
| Terminal UI | Rich |
| Scanning | `socket` + `concurrent.futures` (800 threads) |
| CVE Data | Curated NVD database + optional live API |
| Report | Bootstrap 5 + Chart.js 4 |

---

## ⚠️ Legal Disclaimer

> **CERBERUS is for authorized security assessments only.**
> Only scan systems you own or have explicit written permission to test.
> Unauthorized scanning may violate the CFAA and equivalent laws in your jurisdiction.

---

*Built for gaming infrastructure defenders. Guard your realm.* ⚔
