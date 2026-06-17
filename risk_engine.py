"""
CERBERUS - Risk Engine
Calculates security risk scores and generates recommendations
for gaming infrastructure targets.
"""

from dataclasses import dataclass, field
from scanner import ScanResult, PortResult


# ── Risk rules ──────────────────────────────────────────────────────────────

RISK_RULES = [
    {
        "id":          "open_database",
        "name":        "Exposed Database Port",
        "description": "Database ports are publicly accessible.",
        "score":       25,
        "categories":  ["database"],
        "check":       lambda ports: any(p.category == "database" for p in ports),
        "recommendation": (
            "Restrict database ports (MySQL 3306, PostgreSQL 5432, Redis 6379, "
            "MongoDB 27017) to localhost or a private VLAN. Never expose them "
            "directly to the internet."
        ),
    },
    {
        "id":          "ftp_enabled",
        "name":        "FTP Service Active",
        "description": "FTP transmits credentials in plaintext.",
        "score":       20,
        "categories":  ["transfer"],
        "check":       lambda ports: any(p.port == 21 for p in ports),
        "recommendation": (
            "Disable FTP entirely. Use SFTP (port 22) or SCP instead. "
            "FTP credentials and data travel in clear text and are trivially intercepted."
        ),
    },
    {
        "id":          "no_https",
        "name":        "HTTP Without HTTPS",
        "description": "Web service running without TLS encryption.",
        "score":       15,
        "categories":  ["web"],
        "check":       lambda ports: (
            any(p.port == 80 for p in ports) and
            not any(p.port == 443 for p in ports)
        ),
        "recommendation": (
            "Enable HTTPS using a free certificate from Let's Encrypt. "
            "Redirect all HTTP traffic (port 80) to HTTPS (port 443) and "
            "implement HSTS to enforce secure connections."
        ),
    },
    {
        "id":          "admin_panel",
        "name":        "Admin Panel Exposed",
        "description": "Management interface publicly accessible.",
        "score":       30,
        "categories":  ["admin"],
        "check":       lambda ports: any(p.category == "admin" for p in ports),
        "recommendation": (
            "Restrict admin panels (Webmin, Jupyter, custom panels) behind a VPN "
            "or IP allowlist. Never expose management interfaces to the public internet."
        ),
    },
    {
        "id":          "telnet_active",
        "name":        "Telnet Service Detected",
        "description": "Telnet is unencrypted and obsolete.",
        "score":       35,
        "categories":  ["remote"],
        "check":       lambda ports: any(p.port == 23 for p in ports),
        "recommendation": (
            "Disable Telnet immediately. It sends all data including passwords in "
            "plain text. Replace with SSH (port 22) which provides encrypted communication."
        ),
    },
    {
        "id":          "rcon_exposed",
        "name":        "Game RCON Port Open",
        "description": "Remote console for game server is publicly accessible.",
        "score":       30,
        "categories":  ["gaming"],
        "check":       lambda ports: any(p.port in (25575,) for p in ports),
        "recommendation": (
            "Bind RCON (Minecraft port 25575) to localhost only (127.0.0.1). "
            "Use SSH tunneling to access it remotely. A compromised RCON port "
            "grants full control over the game server."
        ),
    },
    {
        "id":          "rdp_exposed",
        "name":        "RDP Service Accessible",
        "description": "Remote Desktop Protocol exposed to the internet.",
        "score":       25,
        "categories":  ["remote"],
        "check":       lambda ports: any(p.port == 3389 for p in ports),
        "recommendation": (
            "Place RDP behind a VPN. If internet-facing access is required, "
            "enable Network Level Authentication (NLA), restrict to specific IPs, "
            "and use a non-standard port."
        ),
    },
    {
        "id":          "redis_exposed",
        "name":        "Redis Without Authentication",
        "description": "Redis is often deployed without auth and is trivially exploitable.",
        "score":       40,
        "categories":  ["database"],
        "check":       lambda ports: any(p.port == 6379 for p in ports),
        "recommendation": (
            "Bind Redis to 127.0.0.1 in redis.conf (bind 127.0.0.1). "
            "Set a strong requirepass and rename or disable dangerous commands "
            "like FLUSHALL and CONFIG."
        ),
    },
    {
        "id":          "elasticsearch_exposed",
        "name":        "Elasticsearch Publicly Exposed",
        "description": "Elasticsearch has no built-in auth in default config.",
        "score":       35,
        "categories":  ["database"],
        "check":       lambda ports: any(p.port == 9200 for p in ports),
        "recommendation": (
            "Enable Elasticsearch security features (X-Pack) or restrict port 9200 "
            "to localhost. An exposed Elasticsearch instance can leak all indexed data."
        ),
    },
    {
        "id":          "snmp_active",
        "name":        "SNMP Service Running",
        "description": "SNMP can leak detailed network topology information.",
        "score":       15,
        "categories":  ["network"],
        "check":       lambda ports: any(p.port == 161 for p in ports),
        "recommendation": (
            "Disable SNMP if not required. If needed, upgrade to SNMPv3 with "
            "authentication and encryption. Change default community strings "
            "('public', 'private') immediately."
        ),
    },
    {
        "id":          "many_open_ports",
        "name":        "Excessive Attack Surface",
        "description": "Large number of open ports increases exposure.",
        "score":       10,
        "categories":  [],
        "check":       lambda ports: len(ports) >= 6,
        "recommendation": (
            "Apply the principle of least privilege to network services. "
            "Close every port that is not strictly required. "
            "Each open port is a potential entry point for attackers."
        ),
    },
]


# ── Threat levels ────────────────────────────────────────────────────────────

THREAT_LEVELS = [
    {"label": "SECURE",   "min": 0,   "max": 15,  "color": "#00ff88", "icon": "🛡️"},
    {"label": "LOW",      "min": 16,  "max": 30,  "color": "#00bfff", "icon": "🔵"},
    {"label": "MEDIUM",   "min": 31,  "max": 55,  "color": "#ffd700", "icon": "⚠️"},
    {"label": "HIGH",     "min": 56,  "max": 75,  "color": "#ff6b35", "icon": "🔴"},
    {"label": "CRITICAL", "min": 76,  "max": 999, "color": "#ff0044", "icon": "💀"},
]


@dataclass
class RuleTrigger:
    rule_id: str
    name: str
    description: str
    score_added: int
    recommendation: str


@dataclass
class RiskAssessment:
    total_score: int
    capped_score: int          # capped at 100
    threat_level: str
    threat_color: str
    threat_icon: str
    triggered_rules: list[RuleTrigger] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)


def get_threat_level(score: int) -> dict:
    for level in THREAT_LEVELS:
        if level["min"] <= score <= level["max"]:
            return level
    return THREAT_LEVELS[-1]


def assess_risk(scan_result: ScanResult) -> RiskAssessment:
    """Run all risk rules against the open ports and produce a RiskAssessment."""
    open_ports = scan_result.open_ports
    total = 0
    triggered: list[RuleTrigger] = []
    recommendations: list[str] = []

    for rule in RISK_RULES:
        if rule["check"](open_ports):
            total += rule["score"]
            triggered.append(RuleTrigger(
                rule_id=rule["id"],
                name=rule["name"],
                description=rule["description"],
                score_added=rule["score"],
                recommendation=rule["recommendation"],
            ))
            recommendations.append(rule["recommendation"])

    capped = min(total, 100)
    level = get_threat_level(capped)

    # Always add a baseline recommendation
    if not recommendations:
        recommendations.append(
            "No major vulnerabilities detected. Continue regular security audits, "
            "keep all services patched, and monitor logs for unusual activity."
        )

    return RiskAssessment(
        total_score=total,
        capped_score=capped,
        threat_level=level["label"],
        threat_color=level["color"],
        threat_icon=level["icon"],
        triggered_rules=triggered,
        recommendations=recommendations,
    )
