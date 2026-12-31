# Automated CTI, SIEM & SOAR Pipeline (ELK + n8n)

An end-to-end, self-hosted **Cyber Threat Intelligence (CTI)**, **SIEM Detection**, and **SOAR Alert Triage** pipeline built with **Elasticsearch 9**, **Kibana Security**, and **n8n** over Docker Compose — using zero paid connectors, no Logstash, and no standalone TIP.

## Architecture

```mermaid
flowchart LR
    subgraph OSINT["OSINT Threat Feeds"]
        F1["Feodo Tracker (IPs)"]
        F2["Phishing Army (Domains)"]
        F3["ThreatFox (Multi-IOC)"]
        F4["MalwareBazaar (Hashes)"]
        F5["URLhaus (URLs)"]
    end

    subgraph ING["n8n: Ingestion & Lifecycle"]
        W1["Workflow 1: Feed Ingestion<br/>ECS Normalize • Allowlist • Upsert<br/>(Every 6h)"]
        W2["Workflow 2: Daily Expiration<br/>TTL Active → Expired<br/>(Daily 00:00)"]
    end

    subgraph ELK["Elasticsearch & Kibana SIEM"]
        ES1[("cti-indicators")]
        ES2[("cti-allowlist")]
        ES3[("logs-dummy<br/>Optional Test Logs")]
        SIEM["Kibana SIEM<br/>4 Indicator Match Rules<br/>IP • Domain • URL • SHA-256"]
    end

    subgraph SOAR["n8n: SOAR Triage"]
        W3["Workflow 3: SOAR Triage<br/>VT v3 Enrich • Defang • Tag<br/>(Every 5m)"]
    end

    subgraph OUT["Enrichment & Output"]
        VT["VirusTotal v3 API"]
        MAIL["Defanged HTML Triage Report<br/>(Gmail SMTP)"]
    end

    F1 & F2 & F3 & F4 & F5 --> W1
    ES2 -.->|"Filter Trusted"| W1
    W1 --> ES1
    W2 -->|"Expire Stale IOCs"| ES1
    ES1 --> SIEM
    ES3 --> SIEM
    SIEM -->|"Open Alerts"| W3
    W3 -.->|"Tag: soar_triaged"| SIEM
    W3 <--> VT
    W3 --> MAIL
```

---

## Key Capabilities

- **5 Live OSINT Threat Feeds:** Automated ingestion from Abuse.ch **Feodo Tracker** (C2 IPs), **Phishing Army** (domains), **ThreatFox** (IP/Domain/URL/Hash), **MalwareBazaar** (SHA-256/MD5 hashes), and **URLhaus** (malicious URLs).
- **Elastic Common Schema (ECS) Normalization:** All IOCs normalize into ECS `threat.*` fields plus a custom `cti.*` lifecycle namespace (`status`, `expires_at`, `sources`, `tags`).
- **Lite TIP Lifecycle Controls:**
  - Deterministic document IDs (`_update` with `doc_as_upsert: true`) for automatic deduplication.
  - Dynamic **allowlist** (`cti-allowlist`) + subdomain + RFC1918/loopback suppression to prevent false positives.
  - Daily soft **TTL expiration** (`active` → `expired`: 14d IPs, 30d Domains/URLs, 180d File Hashes) preserving historical context.
- **4 Kibana SIEM Indicator Match Rules:** Detects active malicious **Destination IPs**, **DNS Domains**, **URLs**, and **SHA-256 File Hashes**.
- **Automated SOAR Triage:** Polls untagged open SIEM alerts every 5 minutes, enriches IOCs via **VirusTotal v3** (with rate-limit batching), emails a **defanged HTML triage report**, and tags alerts `soar_triaged` via the Kibana Security API to guarantee idempotency.

---

## SOC Design Decisions

- **Soft Expiration over Deletion:** Marking expired IOCs as `cti.status: "expired"` stops SIEM rules (`cti.status: "active"`) from alerting on stale infrastructure while preserving indicators for retrospective investigations.
- **Honest Confidence Provenance:** `threat.indicator.confidence` stores *only* native scores provided by the upstream feed (e.g., ThreatFox) and stores `null` (`N/A (not provided)`) when a feed provides none — avoiding fabricated scores.
- **Automatic IOC Defanging:** Analyst notifications automatically defang URLs, domains, and IPs (`hxxp://`, `[.]`) in the IOC field, summary, and description to prevent accidental clicks.
- **Free SOAR on Elastic Basic:** Built using Elasticsearch alert polling and Kibana's Signal Tags API (`POST /api/detection_engine/signals/tags`), avoiding paid Kibana webhook connectors.

---

## Screenshots

### n8n Automation Workflows

#### 1. CTI Feed Ingestion Pipeline (Every 6h)
![Feed Ingestion Workflow](assets/workflow-1-ingestion.png)

#### 2. Daily IOC Expiration (Daily at 00:00)
![Daily IOC Expiration Workflow](assets/workflow-2-expiration.png)

#### 3. SOAR Alert Triage (Every 5m)
![SOAR Alert Triage Workflow](assets/workflow-3-soar-triage.png)

---

### Elasticsearch & Kibana SIEM

#### 4. Normalized CTI Indicators in Kibana Discover (ECS + Per-Type TTLs)
![Kibana CTI Discover](assets/kibana-cti-discover.png)

#### 5. Custom SIEM Indicator Match Rules (All 4 Enabled & Succeeding)
![Kibana Detection Rules](assets/kibana-detection-rules.png)

#### 6. Triggered SIEM Alerts (1 Critical, 3 High)
![Kibana Alerts](assets/kibana-alerts.png)

#### 7. Closed-Loop Alert Tagging (`soar_triaged` Applied via Kibana API)
![Kibana SOAR Triaged Tag](assets/kibana-alert-triaged-tag.png)

---

### Automated SOAR Analyst Notification

#### 8. Defanged HTML Triage Report (VirusTotal v3 Enrichment + Recommended Action)
![Defanged Triage Email](assets/triage-email-defanged.png)

---

## Repository Structure

```text
├── docker-compose.yml                         # Elasticsearch + Kibana + n8n stack
├── .env.example                               # Environment variable placeholders
├── elasticsearch/
│   ├── cti-indicators-mapping.json            # ECS threat intelligence index mapping
│   ├── cti-allowlist-mapping.json             # Allowlist index mapping
│   ├── cti-allowlist-seed.ndjson              # Sample trusted IP/domain seeds
│   ├── logs-dummy-mapping.json                # Optional manual test telemetry mapping
│   └── logs-dummy-sample.ndjson               # Sample bulk test events
├── n8n-workflows/
│   ├── 01-cti-feed-ingestion.json             # 5-feed OSINT ingestion & allowlist filter
│   ├── 02-cti-daily-expiration.json           # Daily TTL expiration via _update_by_query
│   └── 03-soar-alert-triage.json              # VT v3 enrichment, defanged email, Kibana tag
├── docs/
│   └── CTI-ELK-n8n-Implementation-Guide.pdf   # Full step-by-step build runbook
└── assets/                                    # Workflow, SIEM & triage screenshots
```

---

## Quick Start

For complete copy-paste instructions, see [docs/CTI-ELK-n8n-Implementation-Guide.pdf](docs/CTI-ELK-n8n-Implementation-Guide.pdf).

1. **Start the stack:** Copy `.env.example` to `.env`, set passwords/keys, and run `docker compose up -d`.
2. **Create Elasticsearch indices:** Apply `elasticsearch/cti-indicators-mapping.json`, `cti-allowlist-mapping.json` (+ `cti-allowlist-seed.ndjson`), and optionally `logs-dummy-mapping.json` via Kibana Dev Tools.
3. **Create n8n credentials:** `Elasticsearch API Key` (`Authorization: ApiKey <encoded>`), `Abuse.ch Auth Key` (`Auth-Key`), `VirusTotal API Key` (`x-apikey`), and `Gmail SMTP`.
4. **Import & publish workflows:** Import the 3 JSON files from `n8n-workflows/`, attach your credentials, update the email address in Node 6, and click **Publish**.
5. **Create the 4 Kibana Indicator Match rules** against `cti-indicators` with indicator query `cti.status: "active"` and validate with `elasticsearch/logs-dummy-sample.ndjson`.

---

## Future Roadmap

- Replace `logs-dummy*` with real telemetry shippers (Elastic Agent / Filebeat / Suricata / Zeek).
- Forward SOAR triage reports directly to a custom SOC platform UI via webhook.
- Build a Kibana CTI overview dashboard (IOC counts by feed, type, active vs. expired, and alert trends).
- Add AlienVault OTX + independent multi-source corroboration and time-based confidence decay.
