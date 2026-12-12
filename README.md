# Quillgate AI

**Privacy-first research agent · Agent Stack 48 · Specialized AI Agents**

Quillgate AI turns a question, public URLs, and private documents into a source-cited report. It runs the research pipeline on the computer hosting the app. Optional cloud writing requires approval of the exact text the Writer would send.

[Project brief](submission/project-brief.md) · [Recorded demo](submission/quillgate-demo.mp4) · [Cover image](submission/quillgate-cover.png)

The recording shows real local inference on a synthetic document and labels the cloud approval segment as simulated.

## Quickstart

Clone the repository and open a terminal in the new folder:

```text
git clone https://github.com/aynaakhann/Quillgate-AI.git
cd Quillgate-AI
```

Use Python 3.10 or later and Ollama. The Windows setup and local model runs were verified with Python 3.13. The browser UI requires no Node.js build, and you can use any editor. Open Ollama or start `ollama serve` in a separate terminal before pulling the models. [Ollama setup guide](https://docs.ollama.com/quickstart)

```text
ollama pull llama3.2:1b
ollama pull qwen2.5:1.5b
ollama pull gemma3:1b
```

Run the commands for your shell from the repository root. They create a local `.env` with a generated secret if the file is missing. The app creates `quillgate.db` on first startup. Each teammate creates their own account in their local app. The offline workflow needs no cloud API key or shared database.

### Windows PowerShell

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
if (-not (Test-Path -LiteralPath '.env')) {
    $quillgateSecret = & '.\.venv\Scripts\python.exe' -c "import secrets; print(secrets.token_urlsafe(48))"
    "JWT_SECRET=$quillgateSecret" | Set-Content -LiteralPath '.env' -Encoding ascii
}
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

### macOS or Linux

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
if [ ! -e .env ]; then
  printf 'JWT_SECRET=%s\n' "$(python -c 'import secrets; print(secrets.token_urlsafe(48))')" > .env
fi
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

Open [Quillgate AI](http://127.0.0.1:8000), choose **Create account**, then sign in. Run a single worker so the active encryption keys and pending approvals share the same process. Restarting the app requires signing in again.

### Try an offline report

1. Enter **What does the source say about keeping research data local?**
2. Select **Include relevant cached sources** and **Offline mode**.
3. Run research and open a numbered citation to inspect the source. The report should show zero cloud model traffic. Use **Encrypted Report History** to reopen the report or export Markdown and JSON proof.

The app also accepts up to five public URLs and `.txt`, `.md`, or text-based `.pdf` uploads up to 5 MiB each. The bundled sources are demo fixtures. Cached-source matching uses keywords, and a topic with no matching evidence can require a relevant upload or URL.

## Architecture

```mermaid
flowchart TB
    Browser["Browser workspace"]
    Web["Public websites"]
    Cloud["Optional cloud model"]

    subgraph Host["Computer running Quillgate AI"]
        API["FastAPI and account sessions"]
        Research["Collector → Router → Analyst"]
        LocalWriter["Writer on local Ollama"]
        Approval{"Approve payload and SHA-256?"}
        Gateway["Cloud Writer gateway"]
        Checker["Local Fact-checker"]
        Storage["SQLite with encrypted reports and audit log"]

        API --> Research
        Research -->|Default, offline or privacy check fails| LocalWriter
        Research -->|Cloud opt-in, redact sensitive text| Approval
        Approval -->|Deny or timeout| LocalWriter
        Approval -->|Approve| Gateway
        LocalWriter --> Checker
        Gateway -->|Restore placeholders locally| Checker
        Checker --> Storage
    end

    Browser <-->|Sign-in, research requests and live SSE| API
    Research -->|Public URL collection in online mode| Web
    Gateway <-->|Approved text and Writer response| Cloud
```

| Stage | Implementation |
| --- | --- |
| Collector | [Collector](app/collector.py) extracts public pages, uploads, and cached sources. Public pages are checked against `robots.txt` and have a 2 MiB response cap and a 10-second per-operation network timeout. Large inputs are ranked with BM25 and can use local embeddings. |
| Router | [Router](app/router.py) uses regex checks and local `llama3.2:1b` to classify sensitivity and select the writing route. |
| Analyst | [Pipeline](app/agents.py) uses local `qwen2.5:1.5b` to extract numbered evidence notes. |
| Writer | [Gateway](app/llm.py) streams a report from local `qwen2.5:1.5b` or an approved OpenAI-compatible provider. When a draft omits usable citations, the pipeline can show directly quoted source excerpts. |
| Fact-checker | [Pipeline](app/agents.py) checks direct quotations and uses local `gemma3:1b` to evaluate paraphrases. The report distinguishes supported, unsupported, unverified, and uncited claims. |
| Storage | [Storage](app/storage.py) saves the encrypted report and its metadata-only, hash-chained audit entry in one transaction. |

## Privacy model

- **Default route.** Uploaded files are classified as sensitive. The Collector, Router, Analyst, and Fact-checker operate on the app host. Offline mode skips public fetching and forces local writing. Public URL collection in online mode contacts the requested sites.
- **Cloud opt-in.** Public tasks and sensitive tasks have separate switches. For sensitive tasks, the app attempts to redact emails, phone numbers, IDs, and person names in the Writer input. The approval dialog shows the exact system prompt and Writer input with their SHA-256. Only the approved text is sent. A denied or expired request uses the local Writer. Review the preview for private details that automated redaction may miss.
- **Accounts and storage.** Passwords are hashed with Argon2id. A password-derived Fernet key encrypts the report text, evidence notes, and previews. JWT session cookies are `HttpOnly` and `SameSite=Strict`, with `Secure` on HTTPS. SQLite also stores account records and audit metadata. Deleting all research data clears reports and audit records for the signed-in account and retains the account.
- **Metrics.** The dashboard aggregates tracked model inputs and outputs across saved reports. Each report shows its own estimates. Cloud traffic includes the Writer request and response. Public-page downloads and network overhead are outside this measure.
- **Hosting.** Local means the machine that runs FastAPI and Ollama. A shared installation processes uploads on its host. The included quickstart binds to loopback. Review authentication, request limits, and outbound network isolation before exposing the app to untrusted users. [OWASP outbound request guidance](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)

### Optional configuration

See [`.env.example`](.env.example) for provider settings. Set `CLOUD_BASE_URL`, `CLOUD_API_KEY`, and `CLOUD_MODEL` only if you want to test actual cloud writing. Set `QUILLGATE_DB_PATH` to use a different local SQLite file. Keep `.env`, local databases, uploads, and private reference documents outside public source control.

## Verification

With the virtual environment active, run:

```bash
python -m pytest -q
python eval/benchmark.py
python eval/mixed_citations.py
```

On PowerShell without activation, use `.\.venv\Scripts\python.exe` in place of `python`.

The suite covers authentication and report ownership, URL protection, offline routing, the approval gate, encryption, audit integrity, and storage rollback. The mixed-citations check needs running local Ollama models. It supplies one supported statement and one contradiction to the real checker using a temporary database.

For a local demo page, run `python -m http.server 8010 --bind 127.0.0.1 --directory submission`, then open [localhost:8010](http://127.0.0.1:8010/).

## MCP tools

Run `python -m app.mcp_server` from the repository root to start the optional MCP server over stdio. It exposes `collect_url`, `redact_text`, and `route_task`. The last tool returns a route decision for the caller to inspect. Start Ollama for local classification and name detection.

## Limits

Small local models can miss relevant evidence or misclassify claims. Review sources before relying on a report. Scanned PDFs need a text layer or prior OCR. Offline research requires an uploaded or matching cached source. Health-related reports are for research and require human review.
