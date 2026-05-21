# IP Parser / Mobile Probing Node

FastAPI coordinator plus a rooted Android/Termux agent for checking candidate IP addresses through a mobile network interface.

The coordinator stores probe jobs in SQLite, gives tasks to agents, receives probe results, and can clean up rejected cloud nodes when provider credentials are configured.

## Components

- `server/` - coordinator API, job state, provider clients, campaign runner, install endpoints
- `agent/` - Android/Termux probing agent
- `shared/` - shared Pydantic schemas
- `agent_vendor/` - vendored fallback dependencies for constrained Termux environments
- `tests/` - available unit tests
- `examples/` - non-secret example configuration

## Sensitive Files

Do not commit runtime secrets or generated state. The public repository intentionally excludes:

- `.env`
- `data/`
- `output/`
- `secrets/`
- `*.sqlite3`
- API tokens, cloud service account keys, root passwords, VNC passwords, and provider account IDs

Use `.env.example` as the template for local configuration.

## Local Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env` and replace placeholder tokens before exposing the API.

Run the coordinator:

```bash
export IPPARSER_ADMIN_TOKEN='change-admin-token'
export IPPARSER_AGENT_TOKEN='change-agent-token'
uvicorn server.main:app --host 0.0.0.0 --port 25565
```

Health check:

```bash
curl http://127.0.0.1:25565/health
```

## Docker

```bash
cp .env.example .env
docker compose up -d --build
```

The compose file mounts runtime directories:

- `./data` for SQLite
- `./output` for generated campaign state
- `./secrets` for local provider credentials

These directories are ignored by Git.

## Agent Install

The coordinator exposes a Termux installer and agent bundle:

```bash
curl -fsSL http://YOUR_SERVER_HOST:25565/api/install/termux.sh | bash -s -- \
  --agent-id android-node-1 \
  --agent-token YOUR_AGENT_TOKEN \
  --mobile-interface rmnet_data0 \
  --server-url http://YOUR_SERVER_HOST:25565
```

The Android device must be rooted. The mobile interface name depends on the device and modem stack; common names include `rmnet_data0`, `ccmni0`, `pdp0`, and `wwan0`.

## Campaign Config

Campaign endpoints read from `IPPARSER_CAMPAIGN_CONFIG_PATH`, defaulting to `secrets/campaign-config.json`.

Start from the sanitized example:

```bash
mkdir -p secrets
cp examples/campaign-config.example.json secrets/campaign-config.json
```

Then add real provider credentials only in local ignored files or environment variables.

## API Notes

Admin endpoints require:

```text
Authorization: Bearer <IPPARSER_ADMIN_TOKEN>
```

Agent endpoints require:

```text
Authorization: Bearer <IPPARSER_AGENT_TOKEN>
```

If `TIMEWEB_CLOUD_TOKEN` is not configured, probe jobs can still run, but cloud cleanup for rejected nodes is skipped.

## Tests

```bash
python -m unittest discover -s tests
```
