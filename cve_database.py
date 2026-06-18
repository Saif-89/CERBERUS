"""
CERBERUS - CVE Intelligence Module v3.1
Maps detected service versions to known CVEs with CVSS scores,
affected versions, and patch guidance for defensive security reviews.

Data sourced from public NVD (nvd.nist.gov).
"""

from dataclasses import dataclass, field
from typing import Optional
import re
import json
import urllib.request
import urllib.parse


@dataclass
class CVEEntry:
    cve_id:       str
    description:  str
    cvss_score:   float
    severity:     str
    affected:     str
    patch_action: str
    published:    str
    references:   list[str] = field(default_factory=list)

    @property
    def severity_icon(self) -> str:
        return {"Critical":"💀","High":"🔴","Medium":"🟡","Low":"🔵"}.get(self.severity,"⚪")

    @property
    def cvss_color(self) -> str:
        if self.cvss_score >= 9.0: return "#ff0044"
        if self.cvss_score >= 7.0: return "#ff6b35"
        if self.cvss_score >= 4.0: return "#ffd700"
        return "#00bfff"

    @property
    def severity_bg(self) -> str:
        if self.cvss_score >= 9.0: return "rgba(255,0,68,0.10)"
        if self.cvss_score >= 7.0: return "rgba(255,107,53,0.10)"
        if self.cvss_score >= 4.0: return "rgba(255,215,0,0.08)"
        return "rgba(0,191,255,0.08)"


# ── Curated CVE database ──────────────────────────────────────────────────────

DB: dict[str, list[CVEEntry]] = {

    # ── OpenSSH ──────────────────────────────────────────────────────────────
    "openssh": [
        CVEEntry("CVE-2024-6387","regreSSHion — unauthenticated RCE in sshd via race condition in signal handler on glibc Linux",
                 8.1,"High","OpenSSH 8.5p1 – 9.7p1",
                 "Upgrade to OpenSSH 9.8p1+. Set LoginGraceTime=0 as temporary mitigation. Restrict sshd via firewall.",
                 "2024",["https://nvd.nist.gov/vuln/detail/CVE-2024-6387","https://www.qualys.com/2024/07/01/cve-2024-6387/regresshion.txt"]),
        CVEEntry("CVE-2023-38408","Remote code execution via ssh-agent when agent-forwarding is enabled",
                 9.8,"Critical","OpenSSH < 9.3p2",
                 "Upgrade to OpenSSH 9.3p2+. Disable agent forwarding (ForwardAgent no) unless strictly needed.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-38408"]),
        CVEEntry("CVE-2023-51767","Row-hammer auth bypass — crafted memory fault allows auth skip in some configs",
                 6.8,"Medium","OpenSSH < 9.6",
                 "Upgrade to OpenSSH 9.6+. Harden with MaxAuthTries 3 and LoginGraceTime 20.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-51767"]),
        CVEEntry("CVE-2021-41617","Privilege escalation — sshd fails to drop supplemental groups in AuthorizedKeysCommand",
                 7.0,"High","OpenSSH < 8.8",
                 "Upgrade to OpenSSH 8.8+. Audit AuthorizedKeysCommand and AuthorizedPrincipalsCommand configs.",
                 "2021",["https://nvd.nist.gov/vuln/detail/CVE-2021-41617"]),
        CVEEntry("CVE-2016-20012","Username enumeration via timing differences in OpenSSH authentication",
                 5.3,"Medium","OpenSSH < 8.7",
                 "Upgrade OpenSSH. Add fail2ban or similar to limit brute-force attempts.",
                 "2021",["https://nvd.nist.gov/vuln/detail/CVE-2016-20012"]),
    ],

    # ── nginx ─────────────────────────────────────────────────────────────────
    "nginx": [
        CVEEntry("CVE-2021-23017","Off-by-one in DNS resolver — RCE via crafted DNS UDP response",
                 7.7,"High","nginx < 1.20.1",
                 "Upgrade nginx to 1.20.1+. Restrict resolver to trusted DNS only.",
                 "2021",["https://nvd.nist.gov/vuln/detail/CVE-2021-23017"]),
        CVEEntry("CVE-2022-41741","Memory corruption in ngx_http_mp4_module — crash or info disclosure",
                 7.8,"High","nginx < 1.22.1 / < 1.23.2",
                 "Upgrade nginx. Disable mp4 module in nginx.conf if not needed.",
                 "2022",["https://nvd.nist.gov/vuln/detail/CVE-2022-41741"]),
        CVEEntry("CVE-2019-20372","HTTP request smuggling via keep-alive headers — cache poisoning possible",
                 5.3,"Medium","nginx < 1.17.7",
                 "Upgrade nginx to 1.17.7+. Review reverse-proxy trust chain.",
                 "2020",["https://nvd.nist.gov/vuln/detail/CVE-2019-20372"]),
    ],

    # ── Apache HTTP ───────────────────────────────────────────────────────────
    "apache": [
        CVEEntry("CVE-2021-41773","Path traversal + RCE via mod_cgi — actively exploited in the wild",
                 9.8,"Critical","Apache HTTP Server 2.4.49 ONLY",
                 "Upgrade to 2.4.51+ immediately. Disable Require all denied bypass. Disable mod_cgi.",
                 "2021",["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"]),
        CVEEntry("CVE-2021-42013","Bypass of CVE-2021-41773 fix — still exploitable in 2.4.50",
                 9.8,"Critical","Apache HTTP Server 2.4.49 – 2.4.50",
                 "Upgrade to 2.4.51+. Never run 2.4.49 or 2.4.50.",
                 "2021",["https://nvd.nist.gov/vuln/detail/CVE-2021-42013"]),
        CVEEntry("CVE-2022-31813","mod_proxy header bypass — allows IP restriction bypass",
                 9.8,"Critical","Apache HTTP Server < 2.4.55",
                 "Upgrade to Apache 2.4.55+. Audit X-Forwarded-For trust settings.",
                 "2022",["https://nvd.nist.gov/vuln/detail/CVE-2022-31813"]),
        CVEEntry("CVE-2023-25690","HTTP request smuggling via mod_proxy — splits/smuggles backend requests",
                 9.8,"Critical","Apache HTTP Server < 2.4.56",
                 "Upgrade to Apache 2.4.56+.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-25690"]),
        CVEEntry("CVE-2024-38475","Improper escaping in mod_rewrite allows source code disclosure or RCE",
                 9.1,"Critical","Apache HTTP Server < 2.4.60",
                 "Upgrade to Apache 2.4.60+.",
                 "2024",["https://nvd.nist.gov/vuln/detail/CVE-2024-38475"]),
    ],

    # ── MySQL ─────────────────────────────────────────────────────────────────
    "mysql": [
        CVEEntry("CVE-2023-21980","Shell injection risk in MySQL Shell < 8.0.32 plugin configs",
                 7.1,"High","MySQL Shell < 8.0.32",
                 "Upgrade MySQL Shell. Bind mysqld to 127.0.0.1 — never expose 3306 publicly.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-21980"]),
        CVEEntry("CVE-2022-21417","InnoDB uncontrolled resource consumption — privileged DoS",
                 4.9,"Medium","MySQL 5.7.x < 5.7.38 / 8.0.x < 8.0.29",
                 "Upgrade to MySQL 8.0.29+ or 5.7.38+.",
                 "2022",["https://nvd.nist.gov/vuln/detail/CVE-2022-21417"]),
        CVEEntry("CVE-2012-2122","Authentication bypass in certain MySQL/MariaDB builds — memcmp timing flaw",
                 9.8,"Critical","MySQL < 5.1.63 / < 5.5.24 / < 5.6.6 (old)",
                 "Upgrade MySQL. This is a historic but critical flaw if running old versions.",
                 "2012",["https://nvd.nist.gov/vuln/detail/CVE-2012-2122"]),
    ],

    # ── MariaDB ───────────────────────────────────────────────────────────────
    "mariadb": [
        CVEEntry("CVE-2022-32084","NULL pointer dereference crash via crafted SQL",
                 7.5,"High","MariaDB < 10.7.4",
                 "Upgrade to MariaDB 10.7.4+.",
                 "2022",["https://nvd.nist.gov/vuln/detail/CVE-2022-32084"]),
        CVEEntry("CVE-2023-5157","DoS via out-of-bounds read in PCRE2 component",
                 7.5,"High","MariaDB < 10.11.6 / < 11.1.2",
                 "Upgrade to latest MariaDB stable.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-5157"]),
    ],

    # ── Redis ─────────────────────────────────────────────────────────────────
    "redis": [
        CVEEntry("CVE-2022-0543","Lua sandbox escape in Debian/Ubuntu Redis — full RCE with no auth if port is exposed",
                 10.0,"Critical","Redis on Debian/Ubuntu < 6.0.16",
                 "Upgrade Redis. Bind to 127.0.0.1. Add requirepass. Rename EVAL/SCRIPT commands.",
                 "2022",["https://nvd.nist.gov/vuln/detail/CVE-2022-0543"]),
        CVEEntry("CVE-2023-28425","MSETNX command crash — DoS",
                 5.5,"Medium","Redis 7.0.x < 7.0.10",
                 "Upgrade to Redis 7.0.10+.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-28425"]),
        CVEEntry("CVE-2023-41053","SINTERCARD integer overflow — DoS",
                 5.5,"Medium","Redis 7.2.0",
                 "Upgrade to Redis 7.2.1+.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-41053"]),
        CVEEntry("CVE-2024-31449","Lua library bit module overflow — potential RCE in scripting",
                 7.0,"High","Redis < 7.2.6 / < 7.4.1",
                 "Upgrade to Redis 7.2.6+ or 7.4.1+. Restrict EVAL access to trusted users only.",
                 "2024",["https://nvd.nist.gov/vuln/detail/CVE-2024-31449"]),
    ],

    # ── MongoDB ───────────────────────────────────────────────────────────────
    "mongodb": [
        CVEEntry("CVE-2022-24272","Integer overflow in BSON parser — remote DoS",
                 7.5,"High","MongoDB < 5.0.6 / < 4.4.13",
                 "Upgrade MongoDB. Never expose port 27017 publicly without auth.",
                 "2022",["https://nvd.nist.gov/vuln/detail/CVE-2022-24272"]),
        CVEEntry("CVE-2021-20328","Client-side field level encryption flaw — data exposure",
                 6.8,"Medium","MongoDB Go Driver < 1.5.1",
                 "Upgrade MongoDB Go Driver. Enforce TLS and access control.",
                 "2021",["https://nvd.nist.gov/vuln/detail/CVE-2021-20328"]),
    ],

    # ── PostgreSQL ────────────────────────────────────────────────────────────
    "postgresql": [
        CVEEntry("CVE-2024-0985","Privilege escalation via REFRESH MATERIALIZED VIEW CONCURRENTLY",
                 8.0,"High","PostgreSQL < 16.2 / < 15.6 / < 14.11",
                 "Upgrade to PostgreSQL 16.2+. Review materialized view ownership.",
                 "2024",["https://nvd.nist.gov/vuln/detail/CVE-2024-0985"]),
        CVEEntry("CVE-2023-2454","CREATE SCHEMA privilege escalation by non-superuser",
                 7.2,"High","PostgreSQL < 15.3 / < 14.8",
                 "Upgrade PostgreSQL. Restrict GRANT on public schema.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-2454"]),
        CVEEntry("CVE-2023-39417","Extension script @substitution injection — allows arbitrary SQL",
                 7.5,"High","PostgreSQL < 16.1 / < 15.5",
                 "Upgrade PostgreSQL. Audit installed extensions.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-39417"]),
    ],

    # ── Elasticsearch ─────────────────────────────────────────────────────────
    "elasticsearch": [
        CVEEntry("CVE-2023-31419","StackOverflow DoS via deeply nested boolean queries",
                 7.5,"High","Elasticsearch < 7.17.13 / < 8.9.1",
                 "Upgrade. Set indices.query.bool.max_clause_count. Restrict port 9200 via firewall.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-31419"]),
        CVEEntry("CVE-2021-22145","Memory disclosure via crafted search request",
                 6.5,"Medium","Elasticsearch 7.x < 7.13.4",
                 "Upgrade to 7.13.4+. Enable X-Pack security (free since 7.x).",
                 "2021",["https://nvd.nist.gov/vuln/detail/CVE-2021-22145"]),
    ],

    # ── FTP / vsftpd ─────────────────────────────────────────────────────────
    "vsftpd": [
        CVEEntry("CVE-2011-2523","vsftpd 2.3.4 backdoor — crafted username opens shell on port 6200",
                 10.0,"Critical","vsftpd 2.3.4 (backdoored package only)",
                 "Remove vsftpd 2.3.4 immediately. Verify package checksums. Replace FTP with SFTP.",
                 "2011",["https://nvd.nist.gov/vuln/detail/CVE-2011-2523"]),
    ],
    "ftp": [
        CVEEntry("CVE-2011-2523","vsftpd 2.3.4 backdoor — check if this version is running",
                 10.0,"Critical","vsftpd 2.3.4",
                 "Identify FTP server version. Replace with SFTP over SSH. FTP sends credentials in plaintext.",
                 "2011",["https://nvd.nist.gov/vuln/detail/CVE-2011-2523"]),
    ],

    # ── Apache Tomcat ─────────────────────────────────────────────────────────
    "tomcat": [
        CVEEntry("CVE-2025-24813","Partial PUT allows RCE or info disclosure — no auth required",
                 9.8,"Critical","Tomcat 9.0.0.M1 – 9.0.98 / 10.1.0 – 10.1.34 / 11.0.0 – 11.0.2",
                 "Upgrade to Tomcat 9.0.99+ / 10.1.35+ / 11.0.3+. Disable partial PUT if unused.",
                 "2025",["https://nvd.nist.gov/vuln/detail/CVE-2025-24813"]),
        CVEEntry("CVE-2022-34305","Reflected XSS in Tomcat examples application",
                 6.1,"Medium","Tomcat < 10.0.23 / < 9.0.65",
                 "Upgrade Tomcat. Remove all example web applications from production.",
                 "2022",["https://nvd.nist.gov/vuln/detail/CVE-2022-34305"]),
        CVEEntry("CVE-2023-28708","Session cookie missing HttpOnly flag — XSS session hijack",
                 4.3,"Medium","Tomcat < 10.1.6 / < 9.0.71",
                 "Upgrade Tomcat. Set HttpOnly and Secure flags on all session cookies.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-28708"]),
    ],

    # ── IIS ───────────────────────────────────────────────────────────────────
    "microsoft-iis": [
        CVEEntry("CVE-2022-21907","HTTP.sys RCE — wormable via crafted HTTP request, no auth",
                 9.8,"Critical","IIS on Windows Server 2019/2022 (unpatched Jan 2022)",
                 "Apply KB5009543 / KB5009566. Disable HTTP Trailer Support as mitigation.",
                 "2022",["https://nvd.nist.gov/vuln/detail/CVE-2022-21907"]),
        CVEEntry("CVE-2021-31166","HTTP protocol stack DoS — wormable crash via crafted Accept-Encoding",
                 9.8,"Critical","IIS on Windows 10 2004/20H2 (unpatched May 2021)",
                 "Apply Microsoft May 2021 Patch Tuesday. Update Windows.",
                 "2021",["https://nvd.nist.gov/vuln/detail/CVE-2021-31166"]),
    ],

    # ── OpenSSL ───────────────────────────────────────────────────────────────
    "openssl": [
        CVEEntry("CVE-2022-0778","Infinite loop in BN_mod_sqrt() — DoS in anything parsing certificates",
                 7.5,"High","OpenSSL < 1.0.2zd / < 1.1.1n / < 3.0.2",
                 "Upgrade OpenSSL. This affects nginx, Apache, and any TLS service.",
                 "2022",["https://nvd.nist.gov/vuln/detail/CVE-2022-0778"]),
        CVEEntry("CVE-2022-3786","X.509 Punycode buffer overflow — DoS or potential RCE in OpenSSL 3.x",
                 7.5,"High","OpenSSL 3.0.0 – 3.0.6",
                 "Upgrade to OpenSSL 3.0.7+.",
                 "2022",["https://nvd.nist.gov/vuln/detail/CVE-2022-3786"]),
        CVEEntry("CVE-2023-0286","GeneralName type confusion — memory read or DoS",
                 7.4,"High","OpenSSL < 1.0.2zg / < 1.1.1t / < 3.0.8",
                 "Upgrade to latest OpenSSL for your branch.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-0286"]),
    ],

    # ── PHP ───────────────────────────────────────────────────────────────────
    "php": [
        CVEEntry("CVE-2024-4577","CGI argument injection — RCE with no auth on Windows PHP-CGI",
                 9.8,"Critical","PHP 8.1.x < 8.1.29 / 8.2.x < 8.2.20 / 8.3.x < 8.3.8 on Windows",
                 "Upgrade PHP. Switch from CGI to PHP-FPM. Apply URL rewrite rules as short-term fix.",
                 "2024",["https://nvd.nist.gov/vuln/detail/CVE-2024-4577"]),
        CVEEntry("CVE-2024-5585","Argument injection bypass of CVE-2024-4577 fix",
                 9.8,"Critical","PHP 8.1.x < 8.1.30 / 8.2.x < 8.2.21 / 8.3.x < 8.3.9 on Windows",
                 "Upgrade PHP immediately to patched version.",
                 "2024",["https://nvd.nist.gov/vuln/detail/CVE-2024-5585"]),
    ],

    # ── SMB / EternalBlue ─────────────────────────────────────────────────────
    "smb": [
        CVEEntry("CVE-2017-0144","EternalBlue — SMBv1 RCE, used by WannaCry/NotPetya ransomware",
                 9.8,"Critical","Windows SMBv1 (all unpatched)",
                 "Disable SMBv1: Set-SmbServerConfiguration -EnableSMB1Protocol $false. Apply MS17-010. Block 445 at firewall.",
                 "2017",["https://nvd.nist.gov/vuln/detail/CVE-2017-0144"]),
        CVEEntry("CVE-2020-0796","SMBGhost — buffer overflow in SMBv3 compression, wormable RCE",
                 10.0,"Critical","Windows 10 1903/1909 without KB4551762",
                 "Apply KB4551762. Disable SMBv3 compression as mitigation: Set-ItemProperty HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters DisableCompression 1",
                 "2020",["https://nvd.nist.gov/vuln/detail/CVE-2020-0796"]),
        CVEEntry("CVE-2021-36942","PetitPotam — NTLM relay via MS-EFSRPC, unauthenticated in some configs",
                 7.5,"High","Windows Server (domain controllers especially)",
                 "Apply August 2021 patches. Disable NTLM where possible. Enable EPA on AD CS.",
                 "2021",["https://nvd.nist.gov/vuln/detail/CVE-2021-36942"]),
    ],

    # ── RDP ───────────────────────────────────────────────────────────────────
    "rdp": [
        CVEEntry("CVE-2019-0708","BlueKeep — pre-auth RCE in Remote Desktop Services, wormable",
                 9.8,"Critical","Windows 7 / Server 2008 R2 (unpatched)",
                 "Apply MS19-0708. Enable NLA. Block 3389 at firewall. Use VPN for remote access.",
                 "2019",["https://nvd.nist.gov/vuln/detail/CVE-2019-0708"]),
        CVEEntry("CVE-2022-21990","Remote Desktop Client RCE — attacker-controlled server triggers client exploit",
                 8.8,"High","Windows (unpatched March 2022)",
                 "Apply Microsoft March 2022 Patch Tuesday updates.",
                 "2022",["https://nvd.nist.gov/vuln/detail/CVE-2022-21990"]),
        CVEEntry("CVE-2023-35352","RDP security bypass — certificate validation flaw",
                 7.5,"High","Windows Server 2008–2022 (unpatched July 2023)",
                 "Apply Microsoft July 2023 Patch Tuesday updates.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-35352"]),
    ],

    # ── VNC ───────────────────────────────────────────────────────────────────
    "vnc": [
        CVEEntry("CVE-2023-29988","LibVNCServer use-after-free — RCE or crash via crafted connection",
                 7.5,"High","LibVNCServer < 0.9.14",
                 "Upgrade LibVNCServer. Add authentication. Restrict VNC to localhost + SSH tunnel.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-29988"]),
        CVEEntry("CVE-2019-15681","LibVNCServer memory leak exposes stack data to client",
                 7.5,"High","LibVNCServer < 0.9.13",
                 "Upgrade LibVNCServer. Never expose VNC port directly to internet.",
                 "2019",["https://nvd.nist.gov/vuln/detail/CVE-2019-15681"]),
    ],

    # ── Webmin ────────────────────────────────────────────────────────────────
    "webmin": [
        CVEEntry("CVE-2019-15107","Unauthenticated RCE via password reset — backdoored build",
                 10.0,"Critical","Webmin 1.890 – 1.920 (compromised packages)",
                 "Reinstall from official source. Upgrade to 1.930+. Restrict to VPN only.",
                 "2019",["https://nvd.nist.gov/vuln/detail/CVE-2019-15107"]),
        CVEEntry("CVE-2022-36446","Authentic theme command injection — RCE as root",
                 9.8,"Critical","Webmin < 1.997 / Authentic theme < 21.02",
                 "Upgrade Webmin and Authentic theme. Place behind VPN. Never expose port 10000 publicly.",
                 "2022",["https://nvd.nist.gov/vuln/detail/CVE-2022-36446"]),
    ],

    # ── Docker ────────────────────────────────────────────────────────────────
    "docker": [
        CVEEntry("CVE-2019-5736","runc container escape — overwrite host runc binary, root on host",
                 8.6,"High","Docker < 18.09.2 / runc < 1.0-rc6",
                 "Upgrade Docker. Use rootless containers. Enable seccomp/AppArmor profiles.",
                 "2019",["https://nvd.nist.gov/vuln/detail/CVE-2019-5736"]),
        CVEEntry("CVE-2024-21626","runc working directory leak allows container escape to host",
                 8.6,"High","runc < 1.1.12",
                 "Upgrade runc to 1.1.12+. Update Docker/containerd. Never expose Docker socket.",
                 "2024",["https://nvd.nist.gov/vuln/detail/CVE-2024-21626"]),
    ],

    # ── Minecraft ─────────────────────────────────────────────────────────────
    "minecraft-java": [
        CVEEntry("CVE-2021-44228","Log4Shell — JNDI injection via Log4j2 in Minecraft Java server chat",
                 10.0,"Critical","Minecraft Java < 1.18.1 (Log4j 2.0–2.14.1)",
                 "Update server to 1.18.1+. Update Log4j to 2.17.1+. Add -Dlog4j2.formatMsgNoLookups=true JVM flag.",
                 "2021",["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]),
        CVEEntry("CVE-2021-45046","Log4Shell bypass — CVE-2021-44228 fix was incomplete in Log4j 2.15.0",
                 9.0,"Critical","Log4j 2.0 – 2.15.0",
                 "Upgrade Log4j to 2.17.1+ (not just 2.15.0). Update Minecraft server.",
                 "2021",["https://nvd.nist.gov/vuln/detail/CVE-2021-45046"]),
    ],

    # ── Exim ─────────────────────────────────────────────────────────────────
    "exim": [
        CVEEntry("CVE-2023-42119","NTLM challenge/response buffer overflow — crash or info disclosure",
                 6.5,"Medium","Exim < 4.97",
                 "Upgrade to Exim 4.97+.",
                 "2023",["https://nvd.nist.gov/vuln/detail/CVE-2023-42119"]),
        CVEEntry("CVE-2019-10149","Remote code execution via MAIL FROM command — actively exploited",
                 9.8,"Critical","Exim 4.87 – 4.91",
                 "Upgrade Exim. This was mass-exploited. Verify you are on 4.92+ at minimum.",
                 "2019",["https://nvd.nist.gov/vuln/detail/CVE-2019-10149"]),
    ],

    # ── Android ADB ──────────────────────────────────────────────────────────
    "android-adb": [
        CVEEntry("CVE-2020-0069","MediaTek rootkit via ADB — full root on MediaTek Android with ADB open",
                 9.8,"Critical","MediaTek Android devices with ADB exposed",
                 "Disable ADB immediately: Settings → Developer Options → turn off USB Debugging and Wireless Debugging.",
                 "2020",["https://nvd.nist.gov/vuln/detail/CVE-2020-0069"]),
        CVEEntry("ADB-NOAUTH","ADB over network has NO authentication — full device shell access to anyone on the network",
                 10.0,"Critical","All Android devices with port 5555 open",
                 "Disable wireless ADB. If needed, use adb tcpip only temporarily and disconnect after use.",
                 "N/A",[]),
    ],

    # ── Redis (generic lookup key) ────────────────────────────────────────────
    "redis-noauth": [
        CVEEntry("REDIS-UNAUTH","Redis with no auth and public exposure — full read/write/RCE via CONFIG SET",
                 10.0,"Critical","All Redis instances without requirepass and bound to 0.0.0.0",
                 "Set requirepass in redis.conf. Bind to 127.0.0.1. Rename CONFIG and SLAVEOF commands.",
                 "N/A",[]),
    ],

    # ── Telnet ────────────────────────────────────────────────────────────────
    "telnet": [
        CVEEntry("TELNET-PLAINTEXT","Telnet transmits all data including passwords in clear text — trivially sniffed",
                 9.8,"Critical","All Telnet implementations",
                 "Disable Telnet entirely. Replace with SSH. No modern use case justifies Telnet.",
                 "N/A",[]),
    ],

    # ── Jupyter ───────────────────────────────────────────────────────────────
    "jupyter": [
        CVEEntry("CVE-2022-24758","Jupyter Notebook token authentication bypass via open redirect",
                 7.5,"High","Jupyter Notebook < 6.4.9",
                 "Upgrade to Jupyter Notebook 6.4.9+. Set a strong token or password. Restrict to localhost.",
                 "2022",["https://nvd.nist.gov/vuln/detail/CVE-2022-24758"]),
        CVEEntry("JUPYTER-UNAUTH","Jupyter with no token or password — full code execution as server user",
                 10.0,"Critical","Jupyter Notebook / Lab with auth disabled",
                 "Always set a token or password. Never expose Jupyter publicly. Run behind VPN.",
                 "N/A",[]),
    ],
}

# Alias lookups
DB["ftp-data"]           = DB.get("ftp", [])
DB["smtp"]               = []
DB["http"]               = []
DB["https"]              = []
DB["ssh"]                = DB.get("openssh", [])
DB["minecraft-rcon"]     = [CVEEntry("RCON-UNAUTH","Minecraft RCON with no password gives full server console access",
                             10.0,"Critical","All Minecraft RCON without password",
                             "Set rcon.password in server.properties. Bind RCON to 127.0.0.1 only.",
                             "N/A",[])]
DB["android"]            = DB.get("android-adb", [])
DB["netbios-smb"]        = DB.get("smb", [])


# ── Public lookup function ────────────────────────────────────────────────────

def lookup_cves(service: str, banner: Optional[str] = None, version: Optional[str] = None) -> list[CVEEntry]:
    """
    Return CVEs for a service name + optional banner/version.
    Searches by service name keywords against the DB keys.
    Returns results sorted by CVSS score descending.
    """
    found: dict[str, CVEEntry] = {}
    service_l = service.lower().replace(" ", "-").replace("/", "-").replace("_", "-")
    blob      = f"{service_l} {(banner or '')} {(version or '')}".lower()

    # Direct key match first
    for key in DB:
        key_l = key.lower()
        if key_l in service_l or service_l.startswith(key_l) or key_l.startswith(service_l.split("-")[0]):
            for cve in DB[key]:
                found[cve.cve_id] = cve

    # Keyword scan of banner/version
    KEYWORDS = [
        "openssh","nginx","apache","mysql","mariadb","redis","mongodb","postgresql",
        "elasticsearch","vsftpd","tomcat","microsoft-iis","iis","openssl","php",
        "exim","postfix","webmin","docker","minecraft","smb","rdp","vnc","jupyter",
        "telnet","android","ftp",
    ]
    for kw in KEYWORDS:
        if kw in blob and kw in DB:
            for cve in DB[kw]:
                found[cve.cve_id] = cve

    # Special: ADB port = critical no-auth warning always
    if "android-adb" in service_l or "5555" in blob:
        for cve in DB.get("android-adb", []):
            found[cve.cve_id] = cve

    return sorted(found.values(), key=lambda c: c.cvss_score, reverse=True)


def try_nvd_live(service: str, timeout: int = 4) -> list[CVEEntry]:
    """Optional live NVD lookup — gracefully no-ops if offline."""
    try:
        url = (f"https://services.nvd.nist.gov/rest/json/cves/2.0"
               f"?keywordSearch={urllib.parse.quote(service)}&resultsPerPage=5")
        req = urllib.request.Request(url, headers={"User-Agent":"CERBERUS/3.1"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read())
        results = []
        for item in data.get("vulnerabilities", []):
            c  = item.get("cve", {})
            cid = c.get("id","")
            desc = next((d["value"] for d in c.get("descriptions",[]) if d.get("lang")=="en"), "")[:200]
            metrics = c.get("metrics", {})
            score, sev = 0.0, "Unknown"
            for mk in ["cvssMetricV31","cvssMetricV30","cvssMetricV2"]:
                ml = metrics.get(mk,[])
                if ml:
                    cv = ml[0].get("cvssData",{})
                    score = cv.get("baseScore", 0.0)
                    sev   = cv.get("baseSeverity","Unknown").capitalize()
                    break
            if cid and desc:
                results.append(CVEEntry(cid, desc, score, sev, service,
                    "Check NVD for patch guidance.", c.get("published","")[:4],
                    [f"https://nvd.nist.gov/vuln/detail/{cid}"]))
        return results
    except Exception:
        return []
