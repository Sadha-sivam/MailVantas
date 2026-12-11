<div align="center">

<img src="assets/banner.svg" alt="MailVantas: email threat investigation that shows its work" width="100%">

<br>

<img alt="Python" src="https://img.shields.io/badge/PYTHON-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white">
<img alt="FastAPI" src="https://img.shields.io/badge/API-FASTAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white">
<img alt="Next.js" src="https://img.shields.io/badge/CONSOLE-NEXT.JS%2016-000000?style=for-the-badge&logo=nextdotjs&logoColor=white">
<br>
<img alt="LLM" src="https://img.shields.io/badge/LLM-OPENROUTER%20FREE%20MODELS-7c3aed?style=for-the-badge">
<img alt="MCP" src="https://img.shields.io/badge/MCP-STDIO%20SERVERS-0ea5e9?style=for-the-badge">
<img alt="Docker" src="https://img.shields.io/badge/DEPLOY-DOCKER%20COMPOSE-2496ED?style=for-the-badge&logo=docker&logoColor=white">

<br><br>

<a href="#quick-start"><b>QUICK START</b></a> &nbsp;|&nbsp;
<a href="#how-it-works"><b>HOW IT WORKS</b></a> &nbsp;|&nbsp;
<a href="#architecture"><b>ARCHITECTURE</b></a> &nbsp;|&nbsp;
<a href="#benchmarks"><b>BENCHMARKS</b></a> &nbsp;|&nbsp;
<a href="#api-reference"><b>API</b></a> &nbsp;|&nbsp;
<a href="#documentation"><b>DOCS</b></a>

<br><br>

<img src="assets/agents-live.gif" width="88%" alt="Pixel agents thinking while the LLM planner decides the next investigation step, then the decision card appears">
<br>
<sub><i>A live investigation: the Planner thinks, the LLM's decision arrives with its reasoning, the Scout runs the tool.</i></sub>

</div>

<br>

<div align="center"><img src="assets/div-what.svg" width="100%" alt="What it is"></div>

## Quick Start (Kali Linux / local mode)

1. Extract the project ZIP and enter the `mailvantas_work` directory.
2. Make the launcher executable: `chmod +x scripts/start-local.sh`.
3. Start the local demo: `MAILVANTAS_DEMO_MODE=true ./scripts/start-local.sh`.
4. Open the console at <http://127.0.0.1:3000/inbox>. On Windows, use `powershell -ExecutionPolicy Bypass -File scripts/start-local.ps1`.
5. The API is bound to `127.0.0.1:8000`; local mode is for this machine only. Do not expose it to a LAN or the public internet.

The first launch creates a private `.env` file if one does not already exist. When `MAILVANTAS_DEMO_MODE=true` is set, the launcher seeds three offline-friendly example emails (a routine message, a Unicode-obfuscation example and a forced-authentication example); existing matching demo subjects are not duplicated. Gmail is optional for the demo. To connect Gmail, create a Google Cloud **Web application** OAuth client, enable the Gmail API, add both redirect URIs below as Authorized redirect URIs, add your Google account as a test user, then set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GMAIL_REDIRECT_URI`, and `MAILVANTAS_TOKEN_ENCRYPTION_KEY` in `.env` and restart the backend:

- `http://localhost:8000/api/v1/mailboxes/gmail/callback`
- `http://127.0.0.1:8000/api/v1/mailboxes/gmail/callback`

Use the Gmail read-only scope only. Never paste OAuth client secrets, refresh tokens, or encryption keys into chat or issue reports. If Google reports `redirect_uri_mismatch`, compare the URI in the error with the exact URI configured in Google Cloud and the backend's `GMAIL_REDIRECT_URI`.

## The Mission

MailVantas investigates suspicious email from a raw `.eml` upload or a read-only Gmail mailbox. It parses the message, decides which
checks to run next (link reputation, a safe link fetch, attachment inspection, DNS, sender history, CISA KEV),
and turns everything it finds into a **verdict in which every point of risk cites the evidence that produced it**.

If the message is malicious, it proposes containment, such as quarantining the email or revoking sessions.

> [!IMPORTANT]
> **Nothing happens until an analyst approves it.** Containment is proposed, never silently executed.

<div align="center">

|  |  |  |  |
| :---: | :---: | :---: | :---: |
| **`.eml` in** | **Evidence out** | **Verdict scored** | **Human approves** |
| Raw message, no setup | Typed, cited, traceable | LOW to CRITICAL | Single-use signed token |

</div>

<br>

<div align="center"><img src="assets/div-why.svg" width="100%" alt="Why it is different"></div>

## Personal Gmail Intelligence

The personal workflow adds two advisory views to the existing forensic engine: **Context Change** compares selected fields (link hosts, attachment names, recipient, sender display name, and Reply-To route) against earlier MailVantas-investigated messages from the exact sender; **Human Action Surface** surfaces deterministic language cues for payment, account access, personal-data requests, urgency, links, and attachments. These cues are separately labelled and never change the evidence-based verdict or risk score. No history, unavailable checks, and non-comparable fields remain explicit rather than being treated as safe.

See [Context Change Intelligence](docs/CONTEXT_CHANGE_INTELLIGENCE.md), [Action Surface Intelligence](docs/ACTION_SURFACE_INTELLIGENCE.md), and [Product Differentiation](docs/PRODUCT_DIFFERENTIATION.md).

## Gmail Protection

MailVantas also includes a personal Gmail Chrome extension. After the user connects a read-only Gmail mailbox and configures the extension, it periodically syncs inbox messages through the existing backend and investigation engine. The extension displays backend-generated risk badges, opens an evidence explanation without opening the email, and places a confirmation in front of opening medium-or-higher risk inbox messages. It does not generate desktop notifications or calculate verdicts locally. Clicks to URLs that exactly match recorded suspicious-link evidence are intercepted with a safety confirmation.

The extension currently uses approximately one-minute Chrome alarm polling and exact Gmail message/thread identifiers where Gmail exposes supported DOM attributes. It deliberately shows no badge when it cannot establish an exact match. This is not Gmail Pub/Sub push delivery or a guaranteed real-time/enterprise browser control. See [Chrome extension setup](docs/CHROME_EXTENSION_MVP.md) and [Gmail connector setup](docs/GMAIL_CONNECTOR_SETUP.md).

## Why It Is Different

<table>
<tr>
<td width="50%" valign="top">

### Every score is explained
Risk is the sum of typed evidence factors, for example `E-104 | Deceptive link | +25`. No black-box numbers, no
fabricated CVEs.

</td>
<td width="50%" valign="top">

### The AI shows its thinking
Each planner decision carries a reasoning chain, and with a reasoning model, the model's own thought text. You can
see *why* it ran a tool.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### The AI cannot be talked into stopping
The LLM picks read-only tools only. A `STOP` is refused while questions are open, which defeats "this email is
safe, stop now" prompt injections. **The verdict never depends on the LLM.**

</td>
<td width="50%" valign="top">

### Humans approve containment
Single-use, tenant-bound, role-gated approval tokens. Actions report success only when your connector confirms
them.

</td>
</tr>
<tr>
<td width="50%" valign="top">

### Safe link analysis
Links are fetched with name, DNS *and* connect-time checks, so an emailed link cannot reach your internal network.

</td>
<td width="50%" valign="top">

### Fun to watch
Pixel agents act out each step live: thinking, running tools, filing evidence.

</td>
</tr>
</table>

<br>

<div align="center"><img src="assets/div-console.svg" width="100%" alt="The console"></div>

## The Console

<div align="center">
  <img src="assets/dashboard-console.png" width="94%" alt="MailVantas web console showing investigated emails with their verdicts">
  <br>
  <sub><i>Incident ledger after investigating the sample emails: real verdicts, containment only where warranted.</i></sub>
</div>

<br>

<table>
<tr>
<td width="50%"><img src="assets/agents-thinking.png" alt="Pixel agents with the Planner thinking during a live investigation"><br><sub><b>Live event stream.</b> The Planner is deciding the next step.</sub></td>
<td width="50%"><img src="assets/reasoning-trace.png" alt="Decision trace with the LLM's reasoning steps and expanded thought chain"><br><sub><b>Decision trace.</b> Reasoning steps plus the model's own thought chain.</sub></td>
</tr>
</table>

<br>

<div align="center"><img src="assets/div-how.svg" width="100%" alt="How it works"></div>

## How It Works

<div align="center">
  <img src="assets/pipeline.svg" width="100%" alt="Five stage pipeline: parse, seed evidence, plan and act in a loop, verdict, respond with analyst approval">
</div>

<br>

| Stage | What happens |
| :--- | :--- |
| **1. Parse** | MIME structure, headers, `Authentication-Results` (pass / fail / *unknown*, never assumed), links and URI schemes, hidden Unicode, attachments. |
| **2. Seed evidence** | Parser findings become typed evidence: deceptive links, moniker/UNC links, Unicode obfuscation, scripts, CVE candidates. |
| **3. Plan, act, re-plan** | A planner looks at the open security questions and picks the next read-only tool. Every result becomes new evidence and the planner decides again. Matched **forensic playbooks** (skills) guide the LLM. |
| **4. Verdict** | The verdict engine scores only recorded evidence, giving LOW / MEDIUM / HIGH / CRITICAL with risk provenance. |
| **5. Respond** | Malicious verdicts propose quarantine (plus session revocation for forced-authentication attacks). An analyst approves or rejects each proposal; approved actions are sent to your connectors. |

### Verdicts on the bundled samples

<div align="center">
  <img src="assets/severity.svg" width="100%" alt="Verdict severity ladder: low, medium, high, critical">
</div>

<br>

| Sample | Severity | Risk | Category | Proposed action |
| :--- | :---: | :---: | :--- | :--- |
| Lunch invite (SPF/DKIM/DMARC pass) | `LOW` | 0 | No Threat Observed | none |
| GitHub notification digest | `LOW` | 0 | No Threat Observed | none |
| HR holiday notice | `LOW` | 0 | No Threat Observed | none |
| RTLO character in subject | `MEDIUM` | 20 | Obfuscation / Evasion | none |
| Deceptive link, auth pass | `MEDIUM` | 25 | Credential Phishing | none |
| PayPal look-alike, SPF/DMARC fail + deceptive link | `HIGH` | 50 | Credential Phishing | quarantine |
| Outlook MonikerLink `file:///\\host\...!` | `HIGH` | 55 | Forced Authentication, CVE-2024-21413 (CISA KEV) | quarantine, revoke session |
| `search-ms:` + UNC image, SPF/DMARC fail | `CRITICAL` | 70 | Forced Authentication | quarantine, revoke session |

<br>

<div align="center"><img src="assets/div-arch.svg" width="100%" alt="Architecture"></div>

## Architecture

```mermaid
flowchart LR
    subgraph Console["Web console (Next.js 16)"]
        UI[Incident ledger<br/>Live event stream<br/>Pixel agents<br/>Approval modal]
    end

    subgraph API["FastAPI"]
        AUTH[JWT auth<br/>tenant scoping<br/>RBAC]
        JOBS[Background<br/>investigations]
        SSE[SSE event bus]
        APPROVE[Approval manager<br/>single-use tokens]
    end

    subgraph Pipeline["Investigation pipeline"]
        PARSE[MIME parser] --> SEED[Typed evidence]
        SEED --> PLAN{Planner<br/>Rule / LLM / Hybrid}
        PLAN -->|next tool| TOOLS[Read-only tools]
        TOOLS -->|new evidence| PLAN
        SKILLS[(Forensic<br/>playbooks)] -.-> PLAN
        PLAN -->|stop| VERDICT[Verdict engine]
        VERDICT --> RESPONSE[Response proposals]
    end

    subgraph External["Outside"]
        LLM[OpenRouter<br/>free models]
        INTEL[Quad9 / URLhaus<br/>CISA KEV subset]
        CONN[Your connectors<br/>mail gateway / IdP / SOAR]
    end

    UI <-->|REST + SSE| AUTH
    AUTH --> JOBS --> PARSE
    PLAN <-.->|proposals + reasoning| LLM
    TOOLS --> INTEL
    Pipeline -->|events| SSE --> UI
    RESPONSE --> APPROVE -->|on analyst approval| CONN
    Pipeline --> DB[(SQLite WAL<br/>incidents / evidence / decisions<br/>events / approvals / audit)]
```

<br>

<div align="center"><img src="assets/div-reason.svg" width="100%" alt="Agent reasoning"></div>

## Agent Reasoning

| Planner | How it chooses | Speed |
| :--- | :--- | :--- |
| **Rule** | Information gain over open questions: auth, Unicode, link reputation, forced authentication, attachments, CVE status | milliseconds |
| **LLM** | An OpenRouter model reads the open questions, the evidence, the matched playbooks and the fenced email content, then proposes the next tool as strict JSON | 2 to 50 s per step on free models |
| **Hybrid** (default) | Runs both and arbitrates under a policy (`RULE_FIRST` by default; also `LLM_FIRST`, `CONSENSUS_REQUIRED`, `SAFETY_FIRST`, and more) | n/a |

Every decision stores and streams:

- **Reasoning steps:** open questions, what was already answered, the candidates and their gains, why this choice.
- **Model thought chain:** the model's own reasoning text, when the provider returns it.
- **Overrides:** when the pipeline did not follow the LLM (repeated tool, premature STOP, malformed output, rate
  limit), it records what the LLM proposed and why it was overruled.

> [!NOTE]
> **Guardrails.** Free models only by default (`OPENROUTER_FREE_MODELS_ONLY=true`). No retry on HTTP 429: the LLM is
> switched off for that investigation. Every call is recorded in `forensic_audit.llm_calls` with its model, latency
> and tokens.

<br>

<div align="center"><img src="assets/div-tools.svg" width="100%" alt="Toolkit"></div>

## Tools, MCP Servers and Skills

### Investigation tools

Read-only, chosen by the planner.

| Tool | What it does |
| :--- | :--- |
| `UnicodeAnalyzer` | Bidi overrides (RTLO), zero-width, tag and confusable characters in subject and body |
| `ThreatIntelFeeds` | Quad9 threat-blocking DNS (9.9.9.9, confirmed against unfiltered 9.9.9.10) and URLhaus (needs `URLHAUS_AUTH_KEY`) |
| `UrlSandboxRunner` | SSRF-guarded static fetch: redirects, credential forms, brand impersonation, obfuscated scripts |
| `AttachmentAnalyzer` | ZIP / ISO / TAR / PE static analysis, double extensions, Mark-of-the-Web evasion, bomb limits |
| `dns_spf_dmarc_recon` | Sender domain SPF/DMARC posture when `Authentication-Results` is missing |
| `query_sender_history` | Prior incidents from the same sender or domain in your tenant |
| `CisaKevCorrelator` | Checks a CVE candidate against the bundled CISA KEV subset (`scripts/refresh_kev.py`) |

### Response actions

Analyst-approved and sent to your connectors; see [CONNECTORS.md](docs/CONNECTORS.md).

`quarantine_email` &nbsp;|&nbsp; `revoke_session` &nbsp;|&nbsp; `disable_account` &nbsp;|&nbsp; `force_password_reset` &nbsp;|&nbsp; `block_sender` &nbsp;|&nbsp; `block_ioc` &nbsp;|&nbsp; `search_mailbox_history` &nbsp;|&nbsp; `create_soc_ticket`

### MCP servers

`apps/agents/core/mcp_servers/` contains two Model Context Protocol stdio servers (`initialize`, `tools/list`,
`tools/call`). The pipeline uses the same functions in-process; MCP clients can launch them directly.

| Server | Command | Tools |
| :--- | :--- | :--- |
| DNS | `python -m apps.agents.core.mcp_servers.dns_server` | `dns_resolve`, `spf_dmarc_audit`, `dkim_selector_check` |
| Telemetry | `python -m apps.agents.core.mcp_servers.telemetry_server` | `query_sender_history` |

### Skills (forensic playbooks)

`apps/agents/skills/*/SKILL.md` are matched to each email, recorded on the incident (`activated_skills`) and given to
the LLM planner as trusted guidance.

| Skill | Triggers on |
| :--- | :--- |
| `moniker_exploit_triage` | `file://`, `search-ms:`, UNC and moniker links (NTLM leak, MonikerLink) |
| `oauth_consent_investigation` | OAuth consent and authorize links |
| `bec_financial_recon` | Payment terms in subject or body: wire, invoice, bank, IBAN, payroll, direct deposit |
| `dkim_spf_replay_analysis` | SPF, DKIM or DMARC fail / softfail / neutral / permerror |

<br>

<div align="center"><img src="assets/div-bench.svg" width="100%" alt="Benchmarks"></div>

## Benchmarks

Measured on the 15-message labelled corpus in `scripts/benchmark_manifest.csv`. Full methodology:
[docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Mode | Precision | Recall | False-positive rate | Latency p50 | Latency p95 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Rule planner, offline | **1.00** | **1.00** | **0.00** | 15 ms | 44 ms |
| Rule planner, online (Quad9 + link fetch) | **1.00** | **1.00** | **0.00** | 26 ms | 0.56 s |
| LLM planner (Nemotron 120B, free) | n/a | n/a | n/a | 2 to 50 s per step | 3 to 5 steps per email |

> [!WARNING]
> 15 hand-built messages is a regression check, **not** a real-world accuracy figure. Measure on your own mail.

### Benchmark against other products

```bash
# 1. Label a corpus: corpus/benign/*.eml, corpus/suspicious/*.eml, corpus/malicious/*.eml
# 2. Run MailVantas on it
python scripts/benchmark.py --corpus corpus/ --planner RULE --out results/
# 3. Export the other product's verdicts for the same files (filename + verdict columns), then compare
python scripts/compare_verdicts.py results/verdicts.csv vendor.csv --name "Vendor X" --positive phish,malware,spam
```

The comparison prints precision, recall, F1 and false-positive rate side by side, and lists every message only one
side flagged. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md#benchmark-against-another-product) for corpus sources and
fairness tips.

<br>

<div align="center"><img src="assets/div-start.svg" width="100%" alt="Quick start"></div>

## Quick Start

Requires Python 3.11+ and Node.js 20.9+.

### Personal Gmail mode (recommended for a local single-user install)

1. Copy `.env.example` to `.env` and enter your Google OAuth client ID and secret. Keep the generated 32-byte token-encryption key private.
2. Start the API from the repository root. The server loads the project-root `.env` automatically and binds only to loopback:

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env               # edit .env before starting
uvicorn apps.server:app --host 127.0.0.1 --port 8000 --reload
```

3. Copy `apps/web/.env.local.example` to `apps/web/.env.local`, then start the dashboard:

```bash
cd apps/web
cp .env.local.example .env.local
npm ci
npm run dev
```

Open `http://127.0.0.1:3000` (or `http://localhost:3000` if using the manual Next.js command). The personal dashboard does not ask for a separate MailVantas JWT. Google OAuth is still required to authorize read-only Gmail access. Do not bind local mode to `0.0.0.0` or expose it to another device.

On Kali/Linux, after copying your private `.env` into the project, run `./scripts/start-local.sh`. It creates the Python virtual environment, installs missing Python/web dependencies, creates the matching web environment file, validates the local-mode settings, then starts both services bound to loopback. Press Ctrl+C to stop both. Node.js/npm must already be installed.

### Token-authenticated developer / enterprise mode

Set `MAILVANTAS_ACCESS_MODE=token` (the default) and `MAILVANTAS_ENV=development`. Start the API and mint a short-lived development token, then paste it under **Session Auth**:

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/auth/token -H 'Content-Type: application/json' \
  -d '{"tenant_id":"tenant-dev","roles":["SOC_ANALYST","INCIDENT_RESPONDER"]}'
```

Then start the web console from `apps/web` with `npm ci && npm run dev`.

<details>
<summary><b>Optional: LLM planning</b></summary>

<br>

Set `OPENROUTER_API_KEY` (never commit it) and pick a free model, then switch the tenant to `LLM` or `HYBRID` with
`POST /api/v1/planner-settings` (admin role):

```bash
export OPENROUTER_API_KEY=...
export OPENROUTER_MODEL=nvidia/nemotron-3-super-120b-a12b:free
```

</details>

<br>

<div align="center"><img src="assets/div-prod.svg" width="100%" alt="Production"></div>

## Production

```bash
cp .env.example .env
# Set MAILVANTAS_ENV=production, ENVIRONMENT=production, MAILVANTAS_ACCESS_MODE=token,
# and strong MAILVANTAS_AUTH_SECRET / MAILVANTAS_APPROVAL_HMAC_SECRET values (32+ chars).
docker compose up --build -d
```

- The API refuses to start in production without valid `MAILVANTAS_AUTH_SECRET` and `MAILVANTAS_APPROVAL_HMAC_SECRET`.
- Tokens come from your identity provider: HS256 signed with `MAILVANTAS_AUTH_SECRET`, with `sub`, `tenant_id`,
  `exp` and `roles` claims. The token endpoint is disabled in production.
- Connectors: [docs/CONNECTORS.md](docs/CONNECTORS.md). Liveness: `GET /healthz`. Readiness (admin): `GET /api/v1/readiness`.
- Outbound access needed: UDP/53 to Quad9 (9.9.9.9 and 9.9.9.10), HTTPS for link fetches, and optionally URLhaus
  and OpenRouter.

<br>

<div align="center"><img src="assets/div-api.svg" width="100%" alt="API and tests"></div>

## API Reference

| Method | Path | Purpose |
| :---: | :--- | :--- |
| `POST` | `/api/v1/investigations` | Start a background investigation (multipart `file`), returns `202 {incident_id}` |
| `GET` | `/api/v1/investigations/{id}/events` | Live SSE stream: thinking, decisions with reasoning, tools, evidence, proposals |
| `POST` | `/api/v1/investigate` | Synchronous variant that returns the finished incident |
| `GET` | `/api/v1/incidents`, `/api/v1/incidents/{id}` | Incidents in your tenant |
| `POST` | `/api/v1/incidents/{id}/status` | Set TRIAGED, ESCALATED, CLOSED or FALSE_POSITIVE |
| `POST` | `/api/v1/approve/{token}`, `/api/v1/reject/{token}` | Act on a containment proposal |
| `GET` `POST` | `/api/v1/planner-settings` | Planner mode and arbitration policy (POST: admin) |
| `GET` | `/api/v1/integrations`, `/api/v1/audit-logs` | Integration status, tenant audit log |

Interactive docs: `http://localhost:8000/docs`. Incident status moves from `CLOSED` (benign), `TRIAGED` (suspicious)
or `CONTAINMENT_PROPOSED` to `CONTAINED` once every proposal has been handled and at least one was confirmed by a
connector.

## Tests

```bash
pytest -m "not network"                   # 275 tests, ~15 s, fully offline
pytest -m llm_live -s                     # opt-in: real OpenRouter calls (~6 free requests)
```

Covers verdict correctness, authentication and tenant isolation, approvals with a real local connector, SSRF
(including DNS rebinding), LLM failure modes and prompt injection, reasoning capture, live streaming, MCP
handshakes, persistence and an end-to-end email-to-quarantine flow.

<br>

<div align="center"><img src="assets/div-docs.svg" width="100%" alt="Documentation"></div>

## Documentation

- [Installation](INSTALLATION.md)
- [Configuration and environment variables](CONFIGURATION.md)
- [Testing and verification](TESTING.md)
- [Current project status and limitations](PROJECT_STATUS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Gmail connector setup](docs/GMAIL_CONNECTOR_SETUP.md)
- [Chrome extension setup](docs/CHROME_EXTENSION_MVP.md)
- [Security model](docs/SECURITY_MODEL.md)
- [Known limitations](docs/LIMITATIONS.md)

## Gmail inbox warning prototype

A local Chrome Manifest V3 extension is available in [`apps/extension`](apps/extension). It polls the existing read-only Gmail connector while Gmail is open, reuses the investigation engine, and displays risk badges beside inbox rows. See [`docs/CHROME_EXTENSION_MVP.md`](docs/CHROME_EXTENSION_MVP.md) for setup and the current prototype limitations.


## Personal Gmail Context Change Intelligence

MailVantas compares selected fields in a Gmail message with earlier investigated messages from the same exact sender: link destination hosts, attachment filenames, recipient values, sender display names, and Reply-To addresses. A missing history baseline is reported explicitly; a new value is a reason to review the message, not proof that it is malicious. The Human Action Surface panel separately surfaces deterministic language cues for payment, account access, sensitive personal data, urgency, links, and attachments; these cues never change the verdict or risk score. Sender Patterns summarizes only the Gmail investigations retained by MailVantas, not a complete Gmail contact history. See [`docs/CONTEXT_CHANGE_INTELLIGENCE.md`](docs/CONTEXT_CHANGE_INTELLIGENCE.md) and [`docs/ACTION_SURFACE_INTELLIGENCE.md`](docs/ACTION_SURFACE_INTELLIGENCE.md) for exact scope and safety boundaries.


## Personal Email Investigation Experience

The web console keeps the selected email and incident context visible across its investigation views. The detail view explains what MailVantas observed, what it investigated, what it did not investigate, which tools and evidence records are attached, what remains unknown, and the recorded next step. Timeline event counts are distinguished from persisted tool/evidence records. Exposure Intelligence separates the selected email from the full retained incident set. See [Personal Email Experience Redesign](docs/MAILVANTAS_PERSONAL_EXPERIENCE_REDESIGN_2026-11-29.md) for the exact changes and manual validation checklist.
