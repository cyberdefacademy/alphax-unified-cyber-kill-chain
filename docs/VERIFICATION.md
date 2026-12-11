# Verification Report — AlphaX Unified Cyber Kill Chain

Validated on a clean clone against a live **OWASP Juice Shop** at
`http://127.0.0.1:3000`, with the API executed on the host (Kali, unprivileged
user) against a throw-away PostgreSQL instance.

**Verdict:** the API, HITL command flow, WS console, parsers and the War Room
UI work. One real defect broke *every* tool launch — commands were assembled
with literal `{target}` / `{scan_type}` placeholders and nmap/nuclei received
no valid target. Fixed and re-verified: nmap now reports `3000/tcp open`.

This repository has no automated test suite; verification is the API/UI
exercise recorded below.

---

## 1. Install

```bash
git clone https://github.com/cyberdefacademy/alphax-unified-cyber-kill-chain.git
cd alphax-unified-cyber-kill-chain

# backend
pip install --break-system-packages -r backend/requirements.txt
pip install --break-system-packages --force-reinstall bcrypt==4.1.3   # passlib 1.7.4 fix
cp .env.example .env       # set POSTGRES_PASSWORD, JWT_SECRET, CORS_ORIGINS

# frontend
cd frontend && npm install
```

Requirements: Python 3.11+, Node 20+, PostgreSQL 14+, and the Kali tools you
intend to run (`nmap`, `nuclei`, `sqlmap`, `whatweb`, …) on `PATH`.

## 2. Configure

| Variable | Example | Notes |
|----------|---------|-------|
| `DATABASE_URL` | `postgresql+asyncpg://user:pass@127.0.0.1:5432/alphax` | async driver is required |
| `JWT_SECRET` | ≥32 random chars | tokens are HS256 |
| `EXECUTOR_MODE` | `host` or `docker` | `host` runs tools via `subprocess` on the API host |
| `CORS_ORIGINS` | `http://127.0.0.1:3002` | exact origin of the UI |
| `ALLOWED_TOOLS` | comma list | default 41-tool allow-list; anything else is rejected |

Database tables are created on startup (`Base.metadata.create_all`); no manual
migration is needed for a fresh database.

## 3. Run / use

```bash
# API
nohup python3 -m uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port 8001 \
  > /tmp/alphax_api.log 2>&1 &

# UI
cd frontend && nohup npm run dev -- --port 3002 --host 0.0.0.0 > /tmp/alphax_front.log 2>&1 &

curl -s http://localhost:8001/health
# {"status":"ok","service":"alphax-api","version":"0.2.0","executor":"host","phases":18}
```

HITL flow: **Create command** (status `pending_approval`) → **Approve** →
**Execute** → output streams over `ws://…/ws/engagements/{id}` → the parser
feeds the knowledge graph → the phase advances, or stops at
`blocked_needs_input` with an `ai_pivot` suggestion.

Default credentials: `operator` / `AlphaX!2026` (set in `backend/app/auth.py`
— change before any non-lab use).

## 4. Test evidence

Engagement `Juice Shop 20.1.1 — HITL Lab`, scope `127.0.0.1`:

| Command | Phase | Status | Result |
|---------|-------|--------|--------|
| `nmap {scan_type} {ports} {extra} {target}` | 1 | succeeded | `3000/tcp open` |
| `nuclei -u http://127.0.0.1:3000 -severity critical,high` | 1 | succeeded | templates executed, target loaded |
| `sqlmap -u http://127.0.0.1:3000/rest/products/search?q=apple` | 5 | succeeded | completed; parameter reported non-injectable |

After the fix, a second verification engagement was created and two nmap
commands were run with different parameter sets:

```
RAW: nmap -sV -sC -p 3000  127.0.0.1 -sT
status succeeded
Nmap scan report for localhost (127.0.0.1)
3000/tcp open  ppp?
```

`-sT` is appended automatically because the API runs as a non-root user
(raw-socket SYN scans would fail with `Couldn't open a raw socket`).

### Screenshots

| | |
|---|---|
| ![Login](screenshots/verification/01-login.png) | ![War Room](screenshots/verification/02-war-room.png) |
| Login | War Room — engagement, HITL console |
| ![Monitoring](screenshots/verification/03-monitoring.png) | ![Visual analytics](screenshots/verification/04-visual-analytics.png) |
| Monitoring window | Visual analytics |

## 5. Bugs found and fixed

**Tool commands were assembled with unexpanded placeholders.**

`backend/app/executor.py::assemble_command` did:

```python
try:
    return template.format(**safe)
except KeyError:
    return template          # ← returned the raw template
```

Any optional parameter that the caller did not supply (nmap's `extra`, for
example) raised `KeyError`, and the function returned the **whole unformatted
template**. The operator then saw, approved and executed:

```
nmap {scan_type} {ports} {extra} {target}
```

which makes nmap try to resolve `{target}` as a hostname:

```
Error resolving {target}: Name or service not known
WARNING: No targets were specified, so 0 hosts scanned.
```

Two-part fix:

1. `executor.py` — render missing keys as empty strings instead of bailing out:

   ```python
   class _SafeDict(dict):
       def __missing__(self, key):
           return ""
   return template.format_map(_SafeDict(safe))
   ```

2. `backend/app/routers/commands.py` — merge `ToolSpec` defaults (`ports`,
   `scan_type`, `severity`, …) into the supplied params before assembly, so the
   preview the operator approves matches what actually runs.

Verified with two nmap invocations (explicit and default parameters): both
rendered a valid command line and both scanned Juice Shop successfully.

## 6. Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `Error resolving {target}` in command output | pre-fix build | update and restart the API |
| `Couldn't open a raw socket` | SYN scan as non-root | run as root, or let the API append `-sT` (default) |
| `passlib` / `bcrypt` traceback on login | bcrypt ≥4.1 with passlib 1.7.4 | `pip install --force-reinstall bcrypt==4.1.3` |
| UI calls fail with CORS | `CORS_ORIGINS` does not match the browser origin | set the exact scheme+host+port |
| `Tool '<x>' not in ALLOWED_TOOLS` | tool not allow-listed | add it to `ALLOWED_TOOLS` deliberately |
| Command stuck in `pending_approval` | HITL gate | approve it, then execute |

## 7. Update

```bash
git pull --ff-only
pip install --break-system-packages -r backend/requirements.txt
cd frontend && npm install && npm run build     # or keep using dev server
# restart API + UI
```

The schema is created idempotently at startup, so restarts and version
upgrades keep existing engagements. Back up PostgreSQL before major upgrades.
