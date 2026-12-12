# Quillgate AI

**Agent Stack 48 · Specialized AI Agents**

Quillgate AI helps researchers turn public sources and sensitive documents into cited reports. It gives them control over whether material leaves the device running the app and shows where each verified claim came from.

## How it works

- **Collector** reads public URLs and uploaded text or PDFs, then selects cached documents that match the question.
- **Router** classifies the task and sources locally. Public and sensitive cloud writing have separate opt-ins.
- **Analyst** extracts evidence on the device. **Writer** streams a report with source citations.
- **Fact-checker** checks claims against their cited sources and flags unsupported or uncited claims. A draft with no usable citations can fall back to clearly identified source excerpts.
- **SQLite** keeps encrypted reports and source previews on the host. Each report shows its own citation results and estimated model traffic. A hash-chained audit log records routing and byte counts. The workspace can export Markdown and JSON proof.

The browser talks to FastAPI on the app host. Ollama handles local inference with llama3.2, Qwen2.5, and Gemma 3. The optional OpenAI-compatible Writer receives an exact payload only after approval. Sensitive text goes through local redaction before preview. The recording uses a simulated provider for this step.

## Demo outline

1. Create a local account and run a synthetic document in offline mode.
2. Open a citation and show the source, analyst working notes, and measured tool timings.
3. Enable sensitive cloud writing. Inspect the redacted preview and SHA-256, then approve the simulated request.
4. Show the local/cloud counters, audit verification, and downloadable report proof.

## Technology and limits

Python, FastAPI, Ollama, SQLite, SQLModel, Fernet, server-sent events, and a browser interface. Small local models can miss citations and make incorrect judgments. Review flagged claims before relying on a report. Offline mode uses uploaded or cached sources. A public installation runs research on its host server, so the recorded demo uses synthetic data only.

## Suggested submission tags

Local AI, privacy, human-in-the-loop approval, research, Ollama, FastAPI, SQLite.
