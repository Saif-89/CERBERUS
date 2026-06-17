# ⚔ CERBERUS — Guardian of Gaming Realms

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

  ██████╗███████╗██████╗ ██████╗ ███████╗██████╗ ██╗   ██╗███████╗
 ██╔════╝██╔════╝██╔══██╗██╔══██╗██╔════╝██╔══██╗██║   ██║██╔════╝
 ██║     █████╗  ██████╔╝██████╔╝█████╗  ██████╔╝██║   ██║███████╗
 ██║     ██╔══╝  ██╔══██╗██╔══██╗██╔══╝  ██╔══██╗██║   ██║╚════██║
 ╚██████╗███████╗██║  ██║██████╔╝███████╗██║  ██║╚██████╔╝███████║
  ╚═════╝╚══════╝╚═╝  ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝

           ⚔  Guardian of Gaming Realms  ⚔
        Authorized Security Assessment Tool v1.0
```

---

## 📋 Overview

**CERBERUS** is a lightweight Linux-based cybersecurity tool purpose-built for **authorized** reconnaissance and security assessments of gaming infrastructure — game servers, hosting panels, databases, and web services.

Like the three-headed dog guarding the gates of the underworld, CERBERUS watches three fronts simultaneously:

| Head | Domain |
|------|--------|
| 🎮 Gaming Services | Minecraft, Steam/Source, Rust, ARMA, Terraria |
| 🌐 Web & Admin | HTTP/S, admin panels, Webmin, Jupyter |
| 🗄️ Backend | MySQL, PostgreSQL, Redis, MongoDB, Elasticsearch |

---

## ✨ Features

- **Custom ASCII Cerberus banner** — three-headed dog in Rich terminal styling
- **Concurrent port scanner** — checks 30+ gaming & infrastructure ports in parallel
- **Service fingerprinting** — identifies Minecraft, Steam, databases, admin panels, and more
- **Risk scoring engine** — rule-based scoring system with 11 security checks (0–100 scale)
- **Threat level classification** — SECURE / LOW / MEDIUM / HIGH / CRITICAL
- **HTML dashboard report** — Bootstrap + Chart.js with gauges, bar charts, and doughnut charts
- **Actionable recommendations** — specific remediation advice per finding
- **Banner grabbing** — pulls service banners from HTTP, SSH, FTP
- **Zero external scan dependencies** — pure Python sockets, no nmap required

---

## 🚀 Quick Start

### 1. Clone & Install

```bash
git clone https://github.com/yourusername/cerberus.git
cd cerberus
pip install -r requirements.txt
```

### 2. Run a Scan

```bash
# Scan a target with all default ports
python cerberus.py 192.168.1.10

# Scan a hostname
python cerberus.py gameserver.example.com

# Scan specific ports only
python cerberus.py 10.0.0.5 --ports 22 80 443 25565 3306

# Adjust timeout for slow networks
python cerberus.py 192.168.1.10 --timeout 2.0
```

### 3. View the Report

After the scan, open the generated report:

```bash
# On Linux
xdg-open reports/<target>_<timestamp>.html

# On macOS
open reports/<target>_<timestamp>.html
```

---

## 📊 Risk Scoring

CERBERUS evaluates 11 security rules and builds a cumulative risk score:

| Rule | Score |
|------|-------|
| Redis Exposed (no auth) | +40 |
| Admin Panel Exposed | +30 |
| Telnet Active | +35 |
| Game RCON Port Open | +30 |
| Elasticsearch Exposed | +35 |
| Open Database Port | +25 |
| RDP Exposed | +25 |
| FTP Enabled | +20 |
| No HTTPS | +15 |
| SNMP Active | +15 |
| Many Open Ports (≥6) | +10 |

**Threat Levels:**

| Score | Level | Meaning |
|-------|-------|---------|
| 0–15 | 🛡️ SECURE | Minimal attack surface |
| 16–30 | 🔵 LOW | Minor hardening needed |
| 31–55 | ⚠️ MEDIUM | Moderate risk, review recommended |
| 56–75 | 🔴 HIGH | Significant exposure, act soon |
| 76–100 | 💀 CRITICAL | Severe risk, immediate action required |

---

## 🎮 Scanned Ports

| Port | Service | Category |
|------|---------|----------|
| 22 | SSH | Remote |
| 23 | Telnet | Remote |
| 21 | FTP | Transfer |
| 80 / 443 | HTTP / HTTPS | Web |
| 3306 | MySQL | Database |
| 5432 | PostgreSQL | Database |
| 6379 | Redis | Database |
| 27017 | MongoDB | Database |
| 9200 | Elasticsearch | Database |
| 25565 | Minecraft Java | Gaming |
| 25575 | Minecraft RCON | Gaming |
| 27015 | Steam / Source | Gaming |
| 7777 | Unreal / Terraria | Gaming |
| 28015 | Rust | Gaming |
| 19132 | Minecraft Bedrock | Gaming |
| 2302 | ARMA / Bohemia | Gaming |
| 10000 | Webmin | Admin |
| 9090 | Admin Panel | Admin |
| … | and more | … |

---

## 📁 Project Structure

```
CERBERUS/
├── cerberus.py          # Main entry point, CLI, Rich terminal UI
├── scanner.py           # Concurrent port scanner, banner grabbing
├── risk_engine.py       # Rule-based risk scoring and recommendations
├── report_generator.py  # HTML dashboard (Bootstrap + Chart.js)
├── assets/
│   └── cerberus_logo.txt
├── reports/             # Generated HTML reports (auto-created)
├── requirements.txt
└── README.md
```

---

## 🛠️ Tech Stack

| Layer | Technology |
|-------|-----------|
| Language | Python 3.10+ |
| Terminal UI | [Rich](https://github.com/Textualize/rich) |
| Scanning | Python `socket` + `concurrent.futures` |
| Report Frontend | Bootstrap 5 + Chart.js 4 |
| No external scan deps | Pure sockets, no nmap needed |

---

## ⚠️ Legal Disclaimer

> **CERBERUS is intended for authorized security assessments only.**
>
> Only scan systems you own or have explicit written permission to test.
> Unauthorized port scanning may violate laws including the Computer Fraud and Abuse Act (CFAA) and equivalent legislation in your jurisdiction.
>
> The authors assume no liability for misuse of this tool.

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

*Built for gaming infrastructure defenders. Guard your realm.* ⚔

---

## v2.0 Changelog

### Full Port Scanning
- **`--mode standard`** — scans ports 1–1023 + all ~100 known gaming/service ports (~1,100 total)
- **`--mode full`** — scans all **65,535 TCP ports** using 600 parallel threads
- **`--mode quick`** — ~100 known ports only (fastest)
- **`--mode gaming`** — gaming ports only

### Device Fingerprinting
CERBERUS now guesses the device type and OS from port signatures, banners, and hostnames:

| Device Type | Key Signals |
|-------------|-------------|
| 📱 Android Smartphone | Port 5555 (ADB), hostname keywords |
| 🍎 iPhone / iPad | Port 62078 (lockdownd) |
| 🪟 Windows PC/Server | RDP (3389), SMB (445), MS-RPC (135) |
| 🐧 Linux Server | SSH + nginx/Apache banner, DB ports |
| 📡 Router / Firewall | Web UI + DNS/DHCP, no server ports |
| 💾 NAS / Storage | Ports 5000/5001 + SMB, NFS |
| 🎮 Game Server | Gaming port combinations |
| 📷 IP Camera / DVR | RTSP (554) |
| 🖨️ Network Printer | RAW print (9100), IPP (631) |
| 🏠 IoT Device | MQTT (1883), CoAP (5683) |

### Enhanced Port Database
Expanded from 30 to **120+ known ports** across 15 categories including IoT, DevOps (Docker, Kubernetes), media streaming, VPN, and more.
