# AGENTS.md — eScan

Project-specific guide for AI agents working in this repo. Read before editing.

## What this is

**eScan** — vulnerability scanning toolchain: FOFA/Hunter asset collection → Nuclei scanning → Host extraction → MIIT/aizhan ICP lookup, plus DeepSeek-powered AI Nuclei-template generation. Served via a FastAPI backend (:5050) and a React+TS+Vite SPA dashboard.

Code comments and CLI strings are in **Chinese** — match this style in new code.

## Commands

```bash
# Backend (Python 3.11+, managed by uv)
uv sync                                   # install deps from uv.lock
uv run escan server                       # start FastAPI :5050 + Vite dev :5173
uv run uvicorn escan.web.app:app --port 5050      # backend only
uv run escan pipeline status              # scan cache + DB stats
uv run escan agent convert <md>           # MD→Nuclei YAML (single)
uv run escan agent batch <dir>            # batch (incremental, dedup-aware)
uv run escan pipeline categorized [dir]   # full 4-step scan pipeline
uv run escan intel sync [--source ...]    # 漏洞情报多源同步（增量+幂等）
uv run escan intel list --status pending  # 情报审阅队列
uv run escan intel backfill-fofa --dry-run # AI 补全无查询模板的 FOFA 语法

# Tests (pytest)
uv run pytest tests/ -v
uv run pytest tests/test_utils.py -v      # focused

# DB init (PostgreSQL must be running)
uv run python scripts/init_db.py --create
uv run python scripts/init_db.py --status

# Frontend (cd frontend)
npm install
npm run dev        # Vite dev server :5173, proxies /api → :5050
npm run build      # tsc -b && vite build → frontend/dist/ (served by FastAPI in single-port mode)
npm run lint       # eslint
npm run test       # vitest（jsdom，useSSEStream 等 hook 测试）
```

## Architecture & layer rules

```
escan/
├── config.py            # centralized config + hot-reload (see "Config" below)
├── cli.py               # `escan` entry: agent / pipeline / server subcommands
├── logging_config.py    # root logger, writes logs/vulnscan.log (legacy name)
├── agent/               # AI template gen: converter, prompts, ocr, validator, dedup (4-level)
├── pipeline/            # orchestrator (4 steps) + fofa/hunter/nuclei/icp/miit_icp/cache/checkpoint
├── intel/               # 漏洞情报统一接入：sources/(适配器) clean.py(六步清洗) ai_backfill.py store.py review.py sync.py
├── database/            # models (DDL+migrations), dao (CRUD), connection (pool), maintenance
├── utils/               # network, proxy (pool), retry, files
└── web/                 # FastAPI: app, routes, sse, auth (JWT), launcher, models
frontend/src/            # pages/ components/ hooks/ services/api.ts types/
```

- **DB is optional.** When `DB_HOST` is empty the app runs in no-DB mode; `get_cursor()` yields `None` and all DB code must guard with `if cur is not None:`. Do not assume a cursor exists.
- **Pipeline = 4 steps** (asset collect → Nuclei → host extract → ICP). Each can run standalone via `run_categorized_stepN(...)`; `--resume` / `--step` / `--dir` compose them.
- **Routing split** (`web/app.py`): `public_router` (health, `/auth/login`, SSE streams — no JWT) vs `router` (all business endpoints — JWT via `Depends(require_auth)`). Put new public endpoints in `public_router`.
- **SPA fallback**: any non-`/api/*` path serves `frontend/dist/index.html`. Built frontend must exist at `frontend/dist/` for single-port mode.

## Config — hot-reload is load-bearing

Priority: **env var > `.env.local` > `.env` > default**. Files are watched by mtime and auto-reloaded (3s throttle). `POST /api/config/reload` forces it.

- `.env` is committed (template, **no secrets**). `.env.local` is gitignored and holds real keys — copy `.env → .env.local` and fill in.
- **Module-level constants in `config.py` (`FOFA_KEY`, `ADMIN_PASSWORD`, `DB_HOST`, …) are import-time snapshots and are NOT hot-reloaded.** For any runtime read — especially credentials, proxy toggles, sizes — use `config.get()` / `getbool()` / `getint()` instead of importing the constant.
- `web/auth.py` deliberately reads `config.get("ADMIN_PASSWORD")` live for this reason. Follow the same pattern for new auth/secrets.

## Auth (JWT, single admin)

- `ADMIN_PASSWORD` empty ⇒ auth disabled (anonymous). **Default bind is `127.0.0.1` (`HOST` config)** — in no-password mode the service must not listen on a non-loopback address; app startup logs a warning if it does (`web/auth.py::log_auth_bind_warning`). Docker entrypoint pins `HOST=0.0.0.0` (container port mapping requires it) — set `ADMIN_PASSWORD` there.
- Non-empty ⇒ all `/api/*` (except `public_router`) require `Authorization: Bearer <token>`.
- `JWT_SECRET` empty ⇒ random per-process secret; **all tokens invalidate on restart**.
- **SSE endpoints cannot use the `Authorization` header** (EventSource limitation). Use `?token=` query param validated via `require_auth_query(...)`. See `web/sse.py` + `web/routes/` (按域拆分的路由包，`_common.py` 为共享层/线程注册表/并发控制)。

## DB access pattern

```python
from ..database.connection import get_cursor
with get_cursor() as cur:
    if cur is not None:
        cur.execute("SELECT ...")
# auto commit/rollback + connection returned to pool
```

- Pool is a `ThreadedConnectionPool`; connection failure uses exponential backoff and **self-heals** (don't add permanent "DB dead" flags).
- Schema is migrated by `migrate(cur)` on app startup (idempotent), tracked in `schema_version`. To add a table/column, append a `(version, desc, sql)` tuple to `MIGRATIONS` in `database/models.py` — never edit old migrations.

## Frontend

- React 19 + TypeScript + Vite + react-router 7 + TanStack Query. Pages in `frontend/src/pages/`; API calls centralized in `frontend/src/services/api.ts`; types in `frontend/src/types/index.ts`.
- **数据层约定**：服务端状态一律走 `hooks/queries.ts`（queryKeys + 查询/变更 hooks，变更成功后精准 invalidate）；SSE 实时流（useSSE/useSSELogs）不进缓存，只在事件回调里触发 invalidate。不要在页面里手写 useState+useEffect 轮询。
- SSE hooks: `hooks/useSSE.ts`, `useSSELogs.ts`, `useSSEStream.ts`。前端测试 `npm run test`（vitest + jsdom，已有 useSSEStream 首批用例）。
- Build output `frontend/dist/` is what FastAPI serves in production/Docker. The `Config` page and `public/js/config.js` referenced in older commits have been removed — don't reintroduce.

## Gotchas

- Log file is named `logs/vulnscan.log` (legacy project name "vulnscan"); the `egg-info` dirs `vulnscan.egg-info` and `escan.egg-info` both exist — ignore them.
- `nuclei-poc/`, `output/`, `logs/`, `proxies.txt`, `.env.local` are **gitignored**. `nuclei-poc/` holds a large POC set and is bind-mounted in Docker.
- In Docker, **nuclei is downloaded at runtime** by `scripts/docker-entrypoint.sh` (download failure does not block startup). Don't bake the nuclei binary into the image.
- `.reasonix/`, `_run_icp_task*.py`, `归档.zip` at repo root are scratch/local artifacts — leave them alone.
- The proxy pool has **per-component toggles** (`PROXY_ENABLED_FOFA/HUNTER/NUCLEI/ICP/DEEPSEEK`), not a single global switch. Respect these when adding network calls.

## Docs to read before sensitive edits

- `README.md` — full feature list, env var reference, API table, DB schema versions.
- `escan/config.py` — authoritative list of env vars and the hot-reload contract.
- `escan/database/models.py` — `MIGRATIONS` list (schema history v1→v7).
