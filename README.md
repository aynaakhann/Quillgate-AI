# PrivaScout — Privacy-First Research Agent

> Research agents that keep your data on your device unless you say otherwise.

PrivaScout is a local-first multi-agent research web app. You sign in, enter a topic, public URLs, or sensitive local documents (`.txt`, `.md`, `.pdf`), and watch five specialized stages stream live token by token: **Collector → Router → Analyst → Writer → Fact-checker**.

## Architecture

```mermaid
flowchart LR
    UI["Browser UI (static/)"] -->|"httpOnly SameSite=Strict JWT"| API["FastAPI (app/main.py)"]
    API --> PIPE["Agent Pipeline (app/agents.py)"]
    PIPE --> COL["Collector (app/collector.py)\nSSRF Guard + robots.txt + 2MB Cap"]
    PIPE --> RTR["Router + Redactor (app/router.py, app/redact.py)\nRegex PII + llama3.2:1b"]
    PIPE --> LOCAL["Local Ollama (app/llm.py)\nqwen2.5:1.5b & gemma3:1b"]
    PIPE -->|"Sensitive + Cloud Opt-in"| MODAL["Human Approval Modal\nRedacted Payload + SHA-256"]
    MODAL -->|"Explicit Approve"| CLOUD["Single Cloud Chokepoint (app/llm.py)\nRedacted Text Only"]
    MODAL -->|"Deny"| LOCAL
    CLOUD -->|"Local Placeholder Restore"| PIPE
    PIPE --> DB["SQLite + Fernet + Hash-Chained Audit\n(app/storage.py)"]
```

## Privacy & Security Guarantee

- **What stays local by default:**
  - All uploaded documents (`.txt`, `.md`, `.pdf`) are classified `Sensitive` and processed **locally only** by default.
  - **Collector**, **Router** (`llama3.2:1b`), **Analyst** (`qwen2.5:1.5b`), and **Fact-checker** (`gemma3:1b`) always run on your device.
  - Reports are encrypted at rest in SQLite using **Fernet** with a key derived from your password (`scrypt`), held strictly in server session memory.
  - Passwords use **Argon2id**; sessions use `httpOnly; SameSite=Strict` JWT cookies; login/register endpoints are rate-limited (`5/minute` per IP).
  - Prompts, document text, and API keys are **never logged**—only metadata (`timestamp`, `route`, `bytes_local`, `bytes_cloud`, `approval_granted`) in a SHA-256 hash-chained audit log.
- **What can leave, and only when approved:**
  - Only the **Writer** stage can optionally escalate to an OpenAI-compatible cloud endpoint (`CLOUD_BASE_URL`), and **never** without `router.py` approval **and** your explicit confirmation in the Approval Modal showing the exact SHA-256-bound payload.
  - If the task or sources are `Sensitive` and you opt into cloud quality, emails, phones, IDs, and person names are redacted into placeholders (`[EMAIL_1]`, `[PERSON_1]`, etc.) before you approve, and restored locally in your browser/report.
- **Offline Mode:**
  - Disables both the cloud client and outbound HTTP scraping; runs cleanly on `cached-sources/` and uploaded files.

## Quickstart

### 1. Pull Local Models (Ollama)

```bash
ollama pull qwen2.5:1.5b
ollama pull gemma3:1b
ollama pull llama3.2:1b
```

### 2. Configure & Run

```bash
cd privascout
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env  # set JWT_SECRET and optional CLOUD_API_KEY
uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

Open `http://127.0.0.1:8000`. *(Run with `--workers 1` so in-memory session encryption keys and approval gates stay shared in one process.)*

### 3. Run Tests & Offline Evaluation

```bash
pytest -v
python eval/benchmark.py
```

**Upgraded Research Capabilities:**
- **Local Hybrid Retrieval (`app/collector.py`)**: Uses Ollama local embeddings (`nomic-embed-text`) + BM25 lexical scoring to select top-12 topic-relevant chunks from large PDFs on-device.
- **Sliding-Window NER + Post-Redaction Verification (`app/redact.py`)**: Scans full documents in 2,500-char overlapping windows and verifies zero regex PII leaks before the Approval Modal.
- **Full Claim Groundedness (`app/agents.py`, `app/stats.py`)**: Checks multi-source `[n]` citations, flags uncited substantive assertions (`UNCITED`), and highlights supported/flagged claims inline in the report.

## MCP Server (Track 02)

`app/mcp_server.py` exposes three tools over the Model Context Protocol (`collect_url`, `redact_text`, `route_task`) using the official `mcp` Python SDK:

```bash
python -m app.mcp_server
```

Example MCP client call sequence:
1. `route_task(text="Summarize Alice's clinic note", offline_mode=False, allow_cloud=True)`
2. `redact_text(text="Alice Mercer, alice@example.org")`
3. `collect_url(url="https://example.org/public-health")`

## Honest Limits

- Small local 1B–1.5B models are weaker than frontier cloud models; the `gemma3:1b` fact-checker flags unsupported claims to reduce errors, not eliminate them.
- Offline mode works on `cached-sources/` or uploaded files because live URL scraping requires internet access.
- Live scraping strictly respects each site's `robots.txt` and blocks localhost/private/link-local IPs; prefer public data and APIs.
- **Not medical advice.** A human must review any health-related output.
