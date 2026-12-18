# VAULTGUARD

**Intelligent Digital Forensics & Cyber Threat Reconstruction Platform**

VAULTGUARD ingests authentication, Linux, Windows, web, and firewall logs, normalizes them into a canonical UTC schema, evaluates explainable MITRE ATT&CK rules alongside an Isolation Forest behavioral ML anomaly detector, deterministically reconstructs attack timelines and interactive entity graphs, answers grounded analyst questions via a prompt-injection-resistant RAG assistant, and exports 12-section evidence-backed PDF forensic reports.

---

## Architecture Overview

```mermaid
flowchart LR
    UI["React 19 + TS + Vite\n(Obsidian Teal SOC UI · Vercel)"] -->|"HTTPS / JWT"| API["FastAPI Modular API\n(Render / Docker)"]
    API --> PG[("PostgreSQL 16\n(16 Tables, Alembic 0001→0005)")]
    API --> ENG["Pure Forensic Engine\n(Stream Parser · 6 Rules · Isolation Forest · Union-Find · NetworkX · ReportLab PDF)"]
    API --> AI["Optional Read-Only RAG Layer\n(Gemini / OpenAI-Compatible & Groq · Citation Validator)"]
    API --> FS[("Evidence & PDF Vault\n(UUID Keys + SHA-256)")]
```

## Core Capabilities
- **Streaming Log Ingestion & Normalization:** Bounded-memory CSV / JSON / JSONL parser across 5 categories (`authentication`, `linux_system`, `windows_security`, `web_server`, `network_firewall`), UTC timestamp normalization, IP/port validation, intra-/cross-file SHA-256 deduplication, preserved `ingestion_errors`, CSV formula-injection flags, and **zero fake detections during ingestion**.
- **Explainable Threat Detection & ML Anomaly Engine:**
  - 6 independent pure-Python MITRE ATT&CK rules (`DET-AUTH-BRUTE-001`, `DET-AUTH-SUSP-002`, `DET-PRIV-ESC-003`, `DET-COMP-IND-004`, `DET-DATA-ANOM-005`, `DET-NET-ANOM-006`) with separated `severity` and `confidence`, transparent 0–100 risk scoring, and append-only analyst triage history (`detection_decisions`).
  - Unsupervised Isolation Forest behavioral anomaly detection (`iforest_v1` / `ML-IFOREST-001`) evaluating behavioral time windows with feature attribution, triggered alongside deterministic rules from a single combined scan.
- **Deterministic Attack Reconstruction:** Union-Find correlation over `session_id`, `detection_id`, `source_ip`, `username`, `hostname`, and `ip_pivot`. Only reports **evidence-backed stages**, explicitly documents `missing_evidence` and `is_uncertain` links, separates **Confirmed Observations**, **Suspicious Indicators**, and **Analyst Hypotheses**, and supports persisted collaborative `incident_notes`.
- **Interactive Attack Graph Workspace (`@xyflow/react` + NetworkX):**
  - Full forensic investigation canvas with 5 layout modes (`Left-to-Right Flow`, `Top-to-Bottom Flow`, `Attack Stage Layers`, `Force-Directed`, `Circular Ring`), category collapsing, neighbor expansion, entity search, weighted edge collapsing, and NetworkX centrality metrics.
  - **Attack Path Mode** traces only evidenced hops between source and target entities (explicitly reports when no connected path exists — never invents decorative edges).
  - **Evidence Inspector & Insights Tabs** expose raw log excerpts, linked detections/incidents, choke points, and evidence-backed observations.
  - **Timeline Playback Scrubber** steps chronologically through events at `1x` / `2x` / `4x`, plus SHA-256 JSON graph export.
- **Grounded RAG AI Investigation Assistant:** Plain-English read-only evidence explainer supporting **Gemini**, **OpenAI-compatible / Groq** (`AI_PROVIDER=openai_compatible`), and deterministic offline fallback. Wraps evidence in `<untrusted_log_evidence>` tags, flags prompt-injection attempts, and strips hallucinated event IDs via server-side citation verification.
- **Obsidian Teal SOC Frontend (12 Routes):** Public landing portal (interactive CyberGlobe canvas & console preview), Overview dashboard with live Incident Health Score gauge, Recharts analytics, and multi-filter Recent Events table, Log Ingestion, Detections (Findings / ML Anomalies / Rules), Incidents, Attack Timeline, Attack Graph, AI Assistant, Infrastructure & Evidence Vault (zone topology + append-only SHA-256 custody ledger), Reports, Settings & Users (RBAC operator directory, audit trail, density preference), and mobile-responsive layouts.
- **12-Section PDF Forensic Reports:** Pure-Python ReportLab PDF generation with XML-safe escaping, SHA-256 integrity manifest, report finalization (`admin` / `lead_investigator`), access audit logging (`REPORT_GENERATED`, `VIEWED`, `DOWNLOADED`), and an explicit integrity disclaimer noting that hashes alone do **not** prove original source authenticity.
- **Security Hardening & Multi-Tenant Isolation:** Argon2id password hashing, HS256 JWT auth with server-side logout revocation (`revoked_tokens`), brute-force account lockout, least-privilege RBAC (`admin`, `lead_investigator`, `analyst`, `viewer`), strict `workspace_id` tenant isolation, `extra="forbid"` schemas, parameterized SQLAlchemy queries, sliding-window rate limiting, security headers + HTTPS HSTS, structured JSON logging with secret redaction, and optional Sentry monitoring.

## Frontend Routes
| Route | Page | Purpose |
|---|---|---|
| `/` | Landing | Public portal, CyberGlobe canvas, capabilities, AI overview & workflow |
| `/login` | Auth | JWT sign-in and optional analyst self-registration |
| `/dashboard` | Overview | Live KPIs, Incident Health Score, source/severity charts, top IPs & filterable Recent Events |
| `/ingestion` | Log Ingestion | Streaming upload, category selection, SHA-256 ledger & parsing error drawer |
| `/detections` | Threat Detection | Combined Rules & ML scan, Findings, ML Anomalies (`iforest_v1`), Rule Library & triage drawer |
| `/incidents` | Incidents | Reconstruction queue, status lifecycle, linked evidence logs & persisted analyst notes |
| `/timeline` | Attack Timeline | Chronological progression, gap audit, epistemic badges & correlation peer highlighting |
| `/graph` | Attack Graph | Interactive entity canvas, 5 layouts, Attack Path Mode, Evidence Inspector, Insights & playback |
| `/assistant` | AI Assistant | Grounded RAG chat, confidence badges & verified `VG-EVT-*` citation inspector |
| `/vault` | Infra & Vault | Zone topology, asset digest verification & append-only SHA-256 chain-of-custody ledger |
| `/reports` | Reports | 12-section forensic PDF generator, download registry & finalization |
| `/settings` | Settings & Users | Admin operator directory, RBAC matrix, immutable audit trail & workspace density toggle |

## API Surface (`/api`)
| Tag | Endpoints |
|---|---|
| Health | `GET /api/health` (`200` connected, `503` degraded; reports DB, ML model, storage & AI status) |
| Auth | `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout` |
| Dashboard & Events | `GET /api/dashboard/stats`, `GET /api/events` |
| Logs | `POST /api/logs/upload`, `GET /api/logs`, `GET /api/logs/{log_file_id}`, `GET /api/logs/{log_file_id}/errors` |
| Detections | `GET /api/detections/rules`, `POST /api/detections/run`, `GET /api/detections`, `GET /api/detections/{detection_id}`, `PATCH /api/detections/{detection_id}/status` |
| ML Anomaly | `GET /api/ml/model-info`, `POST /api/ml/anomalies/run` |
| Incidents | `GET /api/incidents`, `GET /api/incidents/{incident_id}`, `PATCH /api/incidents/{incident_id}/status`, `POST /api/incidents/{incident_id}/notes` |
| Reconstruction | `POST /api/reconstruction/run`, `GET /api/incidents/{incident_id}/timeline`, `GET /api/incidents/{incident_id}/correlations` |
| Graph | `GET /api/graph`, `GET /api/graph/neighbors`, `GET /api/incidents/{incident_id}/graph`, `GET /api/graph/export` |
| AI Assistant | `GET /api/assistant/status`, `POST /api/assistant/ask` |
| Vault & Admin | `GET /api/vault/overview`, `GET /api/vault/custody`, `GET /api/audit`, `GET /api/admin/users`, `POST /api/admin/users`, `PATCH /api/admin/users/{user_id}` |
| Reports | `GET /api/reports`, `POST /api/reports`, `POST /api/reports/generate`, `GET /api/reports/{report_id}`, `GET /api/reports/{report_id}/download`, `POST /api/reports/{report_id}/finalize` |

## Database Schema (16 Tables, Alembic `0001 → 0005`)
`users`, `log_files`, `security_events`, `ingestion_errors`, `detection_rules`, `detections`, `detection_events`, `detection_decisions`, `incidents`, `incident_notes`, `incident_events`, `event_correlations`, `investigation_reports`, `evidence_records`, `audit_logs`, `revoked_tokens` *(+ `alembic_version`)*.

Migrations: `0001_initial_schema` → `0002_ingestion_engine` → `0003_detection_engine` → `0004_attack_reconstruction` → `0005_workspace_isolation_and_ml`.

## Quick Start (Local Development)
```powershell
Copy-Item .env.example .env
# Generate JWT_SECRET_KEY:
backend\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))"

# Backend (PostgreSQL required; set DATABASE_URL in .env)
cd backend
.venv\Scripts\alembic.exe upgrade head
.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000

# Frontend (new terminal)
cd frontend
npm install
npm run dev
```

### AI Assistant Configuration (Optional)
Set these in `.env` (server-side only — never expose in `VITE_*` variables):
```env
# Option A: OpenAI-compatible (e.g., Groq)
AI_PROVIDER=openai_compatible
AI_API_KEY=<your-key>
AI_MODEL=openai/gpt-oss-120b
AI_BASE_URL=https://api.groq.com/openai/v1

# Option B: Google Gemini
AI_PROVIDER=gemini
AI_API_KEY=<your-key>
AI_MODEL=<gemini-model>
```
When `AI_PROVIDER=none` or no key is set, VAULTGUARD automatically uses its deterministic offline evidence explainer.

## Sample Datasets
- `backend/sample_logs/attack_graph_demo.json` — multi-stage demo (`k.verma_svc` → `app-srv-01` → `prod-db-02` → `payroll_archive` & `/etc/cron.d/sync` → `203.0.113.210`, plus benign & isolated `unverified-relay` nodes)
- `backend/sample_logs/auth/demo_ssh_attack.log` — raw SSH attack log sequence
- `backend/sample_logs/auth/sample_auth_events.csv` — includes duplicate, malformed IP, bad timestamp, and CSV formula warning
- `backend/sample_logs/auth/sample_windows_security.json` — Windows Event IDs (`4625`, `4672`, `4698`) plus missing timestamp row
- `backend/sample_logs/network/sample_firewall_logs.csv` — includes invalid port `99999`
- `backend/sample_logs/server/sample_web_access.json` & `backend/sample_logs/server/sample_linux_system.csv`

## Testing & CI
CI (`.github/workflows/ci.yml`) runs clean production backend boot checks, `pytest` with coverage and reconstruction benchmark tests, PostgreSQL 16 Alembic migration verification, TypeScript/Vite production builds, and Vitest unit tests.

```powershell
# Backend tests
cd backend
.venv\Scripts\pytest.exe -v --cov=app --ignore=tests/unit/engine/test_reconstruction_benchmark.py
.venv\Scripts\pytest.exe -v tests/unit/engine/test_reconstruction_benchmark.py

# Verify against live PostgreSQL 16
$env:TEST_POSTGRES_URL = "postgresql+psycopg://<USER>:<PASS>@localhost:5432/vaultguard_test"
.venv\Scripts\pytest.exe -v tests/integration/db/test_postgres_migrations.py

# Frontend build, unit tests & Playwright E2E
cd frontend
npm run build
npm test
npm run test:e2e
```

## Offline Fallback Demo (No PostgreSQL / Internet Required)
```powershell
# Headless end-to-end pipeline + real PDF generation:
backend\.venv\Scripts\python.exe scripts\run_offline_demo.py

# Launch interactive FastAPI (:8000) + Vite UI (:5173) against local SQLite demo DB:
.\scripts\start_local_demo.ps1
```

## Deployment & Hosting
- **Render:** [render.yaml](render.yaml)
- **Vercel:** [frontend/vercel.json](frontend/vercel.json)
- **Docker:** [infra/docker/docker-compose.yml](infra/docker/docker-compose.yml) & [infra/docker/backend.Dockerfile](infra/docker/backend.Dockerfile)
- **Database Backups:** `scripts/backup_postgres.ps1` / `scripts/backup_postgres.sh`

## Documentation
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — Vercel + Render + Docker + Managed PostgreSQL, CORS, HTTPS, backups, monitoring & clean-browser checklist
- [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md) — Timed 5-minute live hackathon demo walkthrough
- [docs/PRESENTATION.md](docs/PRESENTATION.md) — 10-slide pitch deck outline
- [docs/PRODUCTION_READINESS_REPORT.md](docs/PRODUCTION_READINESS_REPORT.md) — Production hardening & readiness summary
