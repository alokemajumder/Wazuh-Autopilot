# Deployment

Wazuh Autopilot ships as one image (UI built in) plus Postgres. For a first look, see the demo in [QUICKSTART.md](QUICKSTART.md).

## Requirements

| | |
|---|---|
| Host | Linux or macOS with Docker and Compose v2.24+; 2 vCPU / 2 GB RAM for the platform (more for local models) |
| Wazuh | [Wazuh MCP Server](https://github.com/alokemajumder/Wazuh-MCP-Server) v5.2.2 or later (5.3.0 is current) reachable from the container ([MCP_INTEGRATION.md](MCP_INTEGRATION.md)) |
| Model | Bedrock, Anthropic, OpenAI-compatible, NVIDIA NIM, vLLM, LiteLLM or Ollama ([MODEL_PROVIDERS.md](MODEL_PROVIDERS.md)) |

## Install

```bash
cp .env.example .env
docker compose up -d --build
```

Minimum `.env`:

| Variable | Purpose |
|---|---|
| `POSTGRES_PASSWORD` | Database password (required) |
| `AUTOPILOT_SECRET_KEY` | Session signing key (`openssl rand -base64 48`) |
| `WAZUH_MCP_URL`, `WAZUH_MCP_API_KEY` | MCP server base URL and key (can also be set in the wizard) |
| `MODEL_PROVIDER`, `MODEL_ID`, `MODEL_BASE_URL`, `MODEL_API_KEY`, `AWS_REGION` | Default model (can also be set in the wizard) |
| `AUTOPILOT_ADMIN_EMAIL`, `AUTOPILOT_ADMIN_PASSWORD` | Pre-create the admin; leave the password empty to use the setup wizard |
| `AUTOPILOT_PORT` (8480), `AUTOPILOT_BIND` (127.0.0.1) | Published port |
| `AUTOPILOT_INGEST_KEY` | Webhook key for `POST /api/v1/ingest/wazuh` (generated if unset; read it under **Settings → Ingestion → Reveal**) |
| `AUTOPILOT_METRICS_TOKEN` | If set, `GET /metrics` needs `Authorization: Bearer <token>` (open otherwise) |
| `AUTOPILOT_TOKEN_TTL_MINUTES` (720) | Session lifetime |
| `AUTOPILOT_CORS_ORIGINS` | Comma-separated origins allowed to call the API from a browser (none by default) |
| `AUTOPILOT_ORG_NAME` | Organisation name shown in the console and given to agents |
| `AUTOPILOT_SCHEDULER` (true) | `false` stops scheduled workflows, action expiry and trace retention in this process |
| `LOG_LEVEL` (INFO) | Log verbosity |

Settings live in the database after first boot. Environment values only seed them.

The port binds to loopback. For remote access put a TLS reverse proxy (nginx, Caddy, Traefik, an ALB) in front of 8480. SSE (`/api/v1/events/stream`) needs proxy buffering off (`X-Accel-Buffering: no` is already sent).

Optional compose profiles: `--profile ollama`, `--profile vllm` (NVIDIA GPU), `--profile litellm`. Their images are pinned to a release in `docker-compose.yml` (`ollama/ollama:0.40.25`, `vllm/vllm-openai:v0.35.0`, `ghcr.io/berriai/litellm:v1.115.0`); change the tag there to upgrade.

## Alert ingestion

**Settings → Ingestion**:

- **Poll**: Autopilot calls `get_wazuh_alerts` through MCP every `poll_interval_s`.
- **Webhook**: a Wazuh integration posts to `POST /api/v1/ingest/wazuh` with `X-Autopilot-Ingest-Key`.
- **Both**: duplicates are dropped by Wazuh alert ID.

Alerts at or above `min_level` (default 10) become incidents, grouped by rule and source within `group_window_min`. High and critical incidents start **Alert → Containment**; medium ones start **Alert triage**. `max_runs_per_hour` (default 30) caps LLM spend during alert storms. Incidents beyond the cap are still opened and can be run manually.

Severity alone sends every medium alert down the two-step triage pipeline. **Settings → Ingestion → Workflow selection** (`lane_classifier: "llm"`, off by default) adds one short model call per medium alert, on the fast model if one is set, that can move the alert up to **Alert → Containment**. It cannot move an alert down or skip a run, and if the call fails the severity choice stands.

Model cost settings (prompt caching, the tool result cap, a fast model for routing agents) are described in [AGENTS_AND_SKILLS.md](AGENTS_AND_SKILLS.md#token-cost). Prompt caching is on by default; the fast model is off until you set one. Run the eval suites with several trials before and after changing them.

## Hardening checklist

- Set strong `POSTGRES_PASSWORD` and `AUTOPILOT_SECRET_KEY`. Keep `.env` at mode 600.
- Start at autonomy level **recommend**. Review **Autonomy Policy** rules and protected targets before raising it.
- Give people the least role they need (Analyst / Responder / SOC Manager / Auditor). Use scoped API tokens for integrations.
- Keep the MCP server and 8480 on a private network ([TAILSCALE_MANDATORY.md](TAILSCALE_MANDATORY.md)).
- Run the eval suites after changing models or skills.
- Send traces to your observability stack (**Settings → Observability → OTLP endpoint**, applied on restart) and scrape `/metrics`. Set `AUTOPILOT_METRICS_TOKEN` if the port is reachable by more than the scraper.

## Operations

| Task | How |
|---|---|
| Upgrade | `git pull && docker compose up -d --build`. The schema is created on boot. Built-in agents, workflows and eval suites pick up new defaults (skills, tools, prompts) field by field; any field an admin customized is left alone |
| Backup | `docker compose exec postgres pg_dump -U autopilot autopilot > autopilot.sql`, plus the `autopilot-data` volume |
| Restore | `docker compose exec -T postgres psql -U autopilot autopilot < autopilot.sql` |
| Logs | `docker compose logs -f autopilot` |
| Health | `GET /health` (unauthenticated) and **Agent Health** |
| Retention | Traces older than `trace_retention_days` (default 30) are pruned hourly |
| Restarts | In-flight runs are marked failed on boot; proposals expire after `approval_expiry_minutes` |

## Running without Docker

The PyPI package ships the platform, the built console and the mock Wazuh MCP server:

```bash
python3.12 -m venv /opt/wazuh-autopilot && . /opt/wazuh-autopilot/bin/activate
pip install "wazuh-autopilot[postgres]"
AUTOPILOT_DATA_DIR=/var/lib/wazuh-autopilot DATABASE_URL=postgresql+psycopg://… \
  wazuh-autopilot serve --host 127.0.0.1 --port 8480
```

`uv tool install "wazuh-autopilot[postgres]"` or `pipx install "wazuh-autopilot[postgres]"` does the same in an environment of its own.

The package declares version ranges, so pip picks the newest Strands and `mcp` releases inside them. The Docker image installs the exact versions in `backend/requirements.txt` that CI tested. To install those exact versions with pip, list that file next to the package. Replace `<version>` with the release, for example `3.3.2`:

```bash
pip install -r https://raw.githubusercontent.com/alokemajumder/Wazuh-Autopilot/v<version>/backend/requirements.txt "wazuh-autopilot==<version>"
```

`serve` reads the same environment variables as the container. Add `--proxy-headers` behind a reverse proxy. The `[postgres]` extra pulls in the PostgreSQL driver. Without `DATABASE_URL`, SQLite in the data folder is used, which is fine for evaluation, not for production. The data folder is `--data-dir`, else `AUTOPILOT_DATA_DIR`, else `$XDG_DATA_HOME/wazuh-autopilot` (usually `~/.local/share/wazuh-autopilot`).

`wazuh-autopilot demo` starts the mock fleet and the platform in demo mode on port 8080, with data in `…/wazuh-autopilot/demo`.

From a source checkout instead of PyPI:

```bash
cd backend && python3.12 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
(cd ../ui && npm ci && npm run build)
AUTOPILOT_DATA_DIR=/var/lib/wazuh-autopilot python -m wazuh_autopilot serve --port 8480
```
