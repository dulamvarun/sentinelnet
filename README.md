# SentinelNet — Network Intrusion Detection & Automated Response Lab

> [!CAUTION]
> **LAB-ONLY WARNING:** SentinelNet is strictly an isolated educational and security engineering lab. It intentionally deploys a vulnerable web application (DVWA) and offensive scanning/exploitation tools (`nmap`, `hydra`, `hping3`, `nikto`) bound exclusively to an internal Docker bridge network (`172.28.0.0/24`) and localhost loopback ports (`127.0.0.1`). **Never** run `simulate_attacks.sh` against external networks, production systems, or targets you do not own and have explicit authorization to test.

SentinelNet is a complete, containerized **Network Intrusion Detection and Automated Response (NIDS/IPS)** platform orchestrated with Docker Compose. It pairs **Suricata 7** (with Emerging Threats Open + custom local rules) with the **Elastic Stack** (Filebeat, Elasticsearch, Kibana) and a **Python 3.11 FastAPI Responder** that scores alerts in real time and enforces automatic `iptables`/`nftables` containment with TTL-based expiration, allowlisting, JSON audit logging, and optional Slack/Telegram alerts.

---

## Architecture

```mermaid
flowchart LR
    ATK["Attacker Container<br/>172.28.0.30<br/>(nmap, hydra, hping3, nikto)"] -->|"Attack Traffic"| FW["iptables / nftables<br/>(Victim NetNS)"]
    FW -->|"Allowed Packets"| VIC["Victim Container<br/>172.28.0.20<br/>(Nginx + DVWA + OpenSSH)"]
    FW -.->|"AF_PACKET Tap (eth0)"| SUR["Suricata IDS 7.0<br/>(ET Open + local.rules)"]
    SUR -->|"EVE JSON<br/>(eve.json)"| FB["Filebeat 8.15.3<br/>(172.28.0.12)"]
    SUR -->|"EVE JSON<br/>(eve.json)"| RSP["FastAPI Responder<br/>(Port 8000)"]
    RSP -->|"Dynamic DROP / Unblock"| FW
    RSP -->|"JSON Audit Log<br/>(audit.jsonl)"| FB
    RSP -.->|"Webhooks (Optional)"| NOTIF["Slack / Telegram"]
    FB -->|"Ingest Pipeline<br/>(GeoIP + Index)"| ES["Elasticsearch 8.15.3<br/>(172.28.0.10:9200)"]
    ES --> KIB["Kibana 8.15.3<br/>(172.28.0.11:5601)"]
    KSET["kibana-setup<br/>(Auto-provision)"] -->|"Index Template +<br/>Dashboard NDJSON"| KIB
```

### Tech Stack & Pinned Versions
- **Suricata IDS (`jasonish/suricata:7.0.8`)**: Inspects `eth0` inside the `victim` network namespace via `AF_PACKET`, logging alerts, HTTP, SSH, DNS, and flow telemetry to `/var/log/suricata/eve.json`.
- **Elastic Stack (`8.15.3`)**:
  - **Filebeat**: Tails `eve.json` and Responder's `audit.jsonl`.
  - **Elasticsearch**: Stores enriched telemetry using an ingest pipeline (`sentinelnet-enrich`) and strict mapping template (`sentinelnet-template`).
  - **Kibana + `kibana-setup`**: Auto-provisions the `sentinelnet-*` Data View and the **SentinelNet IDS & Response Dashboard**.
- **Responder (`python:3.11-slim` + FastAPI)**: Scores incoming alerts, manages sliding-window threat scores, enforces `iptables`/`nftables` `INPUT DROP` rules, auto-unblocks after `BLOCK_TTL_SECONDS`, and exposes a REST control plane.
- **Victim (`debian:bookworm-slim`)**: Runs `nginx`, `php-fpm`, `mariadb` (pre-initialized DVWA v2.5 at low security), and `openssh-server`.
- **Attacker (`debian:bookworm-slim`)**: Pre-loaded with `nmap`, `hydra`, `hping3`, `nikto`, and `curl`.

---

## Setup Steps

1. **Clone and configure environment variables**:
   ```bash
   cp .env.example .env
   # Edit .env to customize lab passwords, thresholds, or Slack/Telegram webhooks
   ```

2. **Start the entire SentinelNet stack**:
   ```bash
   docker compose up -d --build
   ```
   Wait until all services report `healthy`:
   ```bash
   docker compose ps
   ```

3. **Access the interfaces** (bound to `127.0.0.1` for safety):
   - **Kibana Dashboard**: `http://127.0.0.1:5601/app/dashboards#/view/sentinelnet-overview`
   - **Responder API (Swagger Docs)**: `http://127.0.0.1:8000/docs`
   - **DVWA Victim App**: `http://127.0.0.1:8080` (default DVWA credentials: `admin` / `password`)

4. **Run the 2-minute attack demo & automated verification**:
   ```bash
   chmod +x simulate_attacks.sh verify.sh
   ./verify.sh
   ```

### Responder REST Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Service health, active firewall backend, and blocked IP count |
| `GET` | `/alerts?limit=100&ip=&severity=` | Recent Suricata alerts with computed threat scores |
| `GET` | `/blocked` | Currently blocked IPs with remaining TTL, score, and trigger reason |
| `POST` | `/unblock/{ip}` | Immediately remove an IP from `iptables`/`nftables` and audit log it |
| `GET` | `/allowlist` | List permanently trusted IPs |
| `POST` | `/allowlist` | Add an IP (`{"ip": "x.x.x.x", "reason": "..."}`) and unblock if active |

---

## Screenshots

> Add screenshots after running `./verify.sh` and opening Kibana:

- **Kibana SentinelNet Overview Dashboard** (`Alerts Over Time`, `Top Attacker IPs`, `Alert Categories`, `Targeted Ports`, `Attacker Geo Map`, `Blocked IP Count`):
  `![SentinelNet Kibana Dashboard](screenshots/kibana-dashboard.png)`
- **Responder API `/blocked` & `/alerts` Output**:
  `![Responder API Output](screenshots/responder-api.png)`
- **Automated Verification (`./verify.sh`) Output**:
  `![Verification Output](screenshots/verify-output.png)`

---

## Custom Suricata Rules & MITRE ATT&CK Mapping

All custom rules live in [local.rules](file:///c:/Users/varun/OneDrive/Documents/sentinelnet/suricata/rules/local.rules) alongside the **Emerging Threats Open (`et/open`)** ruleset enabled via `suricata-update` during image build.

| SID | Rule Message | Detection Logic | MITRE Tactic | MITRE Technique |
| :--- | :--- | :--- | :--- | :--- |
| `1000001` | Nmap TCP SYN Port Scan Detected | `15+` TCP SYN (`flags:S,12`) packets from one source within `5s` | Discovery | `T1046` (Network Service Discovery) |
| `1000002` | TCP Xmas Stealth Scan Detected | `5+` TCP Xmas (`flags:FPU,12`) packets from one source within `5s` | Discovery | `T1046` (Network Service Discovery) |
| `1000003` | Nmap Scripting Engine HTTP Scan | `http.user_agent` contains `Nmap Scripting Engine` | Discovery | `T1046` (Network Service Discovery) |
| `1000010` | SSH Brute Force Connection Burst | `4+` TCP SYN connections to port `22` from one source within `30s` | Credential Access | `T1110.001` (Password Guessing) |
| `1000011` | Automated SSH Brute Force Session Burst | `4+` established SSH app-layer sessions to port `22` within `30s` | Credential Access | `T1110.001` (Password Guessing) |
| `1000020` | HTTP SQL Injection Attempt in URI | PCRE on `http.uri` for `' OR 1=1`, `UNION SELECT`, `SLEEP()`, `BENCHMARK()` | Initial Access | `T1190` (Exploit Public-Facing App) |
| `1000021` | HTTP SQL Injection Attempt in POST Body | PCRE on `http.request_body` for SQLi tautologies and `UNION SELECT` | Initial Access | `T1190` (Exploit Public-Facing App) |
| `1000022` | DVWA SQLi Endpoint Tautology Probe | URI hits `/vulnerabilities/sqli` with quotes or SQL comments (`--`, `#`) | Initial Access | `T1190` (Exploit Public-Facing App) |
| `1000023` | HTTP XSS Attempt in URI | PCRE on `http.uri` for `<script`, `onerror=`, `javascript:`, `alert(` | Execution | `T1059.007` (JavaScript) |
| `1000024` | HTTP XSS Attempt in POST Body | PCRE on `http.request_body` for script/event handler payloads | Execution | `T1059.007` (JavaScript) |
| `1000030` | ICMP Flood Detected | `30+` ICMP Echo Requests (`itype:8`) from one source within `5s` | Impact | `T1498.001` (Direct Network Flood) |
| `1000031` | TCP SYN Flood Detected | `100+` stateless TCP SYNs (`flags:S,12`) from one source within `3s` | Impact | `T1498.001` (Direct Network Flood) |
| `1000040` | Directory Scanner User-Agent Detected | `http.user_agent` matches `nikto`, `gobuster`, `dirb`, `ffuf`, `wfuzz` | Reconnaissance | `T1595.003` (Wordlist Scanning) |
| `1000041` | HTTP 404 Directory Enumeration Burst | `10+` HTTP `404` responses to the same client (`track by_dst`) within `10s` | Reconnaissance | `T1595.003` (Wordlist Scanning) |
| `1000042` | Sensitive Web Path Enumeration | `3+` requests to `.env`, `.git`, `wp-login.php`, `phpinfo.php`, `/admin` in `15s` | Reconnaissance | `T1595.003` (Wordlist Scanning) |

---

## Tuning & False Positives

- **Network Variable Scoping (`HOME_NET` / `EXTERNAL_NET`)**: Docker bridge networks use RFC1918 `172.16.0.0/12` addressing. In [suricata.yaml](file:///c:/Users/varun/OneDrive/Documents/sentinelnet/suricata/suricata.yaml), `HOME_NET` is narrowed to `[172.28.0.20/32]` (the victim host) and `EXTERNAL_NET` is `!$HOME_NET` so internal attacker traffic is properly evaluated against `$EXTERNAL_NET -> $HOME_NET` signatures.
- **Checksum Offloading in Containers**: Virtual `veth` pairs often omit TCP/UDP checksums until packets leave the host NIC. `af-packet.checksum-checks: no` and `stream.checksum-validation: no` prevent Suricata from silently dropping valid lab traffic.
- **Response-Direction Rules (SID `1000041`)**: HTTP 404 responses originate from the victim (`$HOME_NET -> $EXTERNAL_NET`). The rule uses `track by_dst` and `metadata: offender dst`, which the Responder and Elasticsearch ingest pipeline inspect so the client (`dest_ip`), not the victim server, is scored and blocked.
- **Allowlisting Trusted Infrastructure**: Keep management, SIEM (`172.28.0.10`, `172.28.0.11`, `172.28.0.12`), gateway (`172.28.0.1`), and victim (`172.28.0.20`) IPs in `ALLOWLIST_IPS` or add them dynamically via `POST /allowlist` to prevent self-DoS.
- **Threshold & Score Calibration**: Adjust `BLOCK_THRESHOLD_SCORE` (default `100`), `BLOCK_WINDOW_SECONDS` (`120`), and `BLOCK_TTL_SECONDS` (`300`) in `.env` depending on how aggressively you want single-burst scans versus multi-stage attacks to trigger containment.
- **Suppressing Noisy ET Open Rules**: Add noisy SIDs to `/etc/suricata/disable.conf` and re-run `suricata-update` if legitimate internal traffic triggers informational ET Open signatures.

---

## Project Summary (Resume-Ready)

- Engineered **SentinelNet**, a containerized Network Intrusion Detection and Automated Response (NIDS/IPS) lab orchestrated with Docker Compose, integrating **Suricata 7** (`ET Open` + 15 custom MITRE ATT&CK-mapped rules) with **Filebeat, Elasticsearch, and Kibana**.
- Built an asynchronous **Python 3.11 FastAPI Responder** that tails Suricata `eve.json` telemetry in real time, applies sliding-window threat scoring, and enforces automated **iptables/nftables** containment with TTL-based auto-unblocking, IP allowlisting, JSON audit logging, and Slack/Telegram webhook alerting.
- Automated **Elasticsearch** ingest enrichment (GeoIP mapping and offender normalization) and **Kibana** saved-object provisioning to deliver real-time dashboards tracking alert velocity, top attacker IPs, MITRE categories, targeted ports, geo distribution, and blocked host counts.
- Developed reproducible attack simulation (`simulate_attacks.sh`) and end-to-end verification (`verify.sh`) pipelines validating detection and firewall containment against Nmap scans, Hydra SSH brute-forcing, DVWA SQLi/XSS, Nikto enumeration, and hping3 ICMP/SYN floods.
