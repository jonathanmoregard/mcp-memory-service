# Security Review — mcp-memory-service

- **Repository:** doobidoo/mcp-memory-service @ v10.38.3
- **Fork under review:** jonathanmoregard/mcp-memory-service
- **Scope:** Python source under `src/mcp_memory_service/`, FastAPI web surface, OAuth middleware, ingestion pipeline, storage backends, Node.js `claude-hooks/`, shipped scripts.
- **Method:** Static review. No dynamic testing. Findings are manually verified against source where noted; unverified items are flagged.
- **Reviewer:** automated audit (Claude Opus 4.7), claims spot-checked against source.

---

## Summary

| Severity | Count |
|---|---|
| Critical | 1 |
| High | 3 |
| Medium | 5 (M-5 downgraded post-verification — see §M-5) |
| Low | 4 |
| Informational | 3 |

Most defensive primitives are in place: `secrets.compare_digest` for API-key comparison, PyJWT for OAuth, SHA-256 verification of the downloaded ONNX model, a safe tar extractor, `_sanitize_log_value` helpers. The critical and high findings are concentrated in: (a) a complete auth bypass on the documents router, (b) CORS policy interaction with the `api_key` query-parameter fallback, (c) absence of rate limiting, and (d) credential handling in logs and model-cache keys.

---

## Critical

### C-1: Unauthenticated document ingestion / deletion router

- **File:** `src/mcp_memory_service/web/api/documents.py` (all 8 route decorators, verified via grep — zero `Depends(...)` calls in the file).
- **Mounted at:** `/api/documents/*` in `src/mcp_memory_service/web/app.py:311`.
- **Routes:** `POST /upload`, `POST /batch-upload`, `GET /status/{id}`, `GET /history`, `DELETE /remove/{id}`, `DELETE /remove-by-tags`, `GET /search-content/{id}`.
- **Problem:** Every other router (`memories`, `search`, `manage`, `analytics`, `backup`, `consolidation`, `server`, `quality`, `harvest`) declares `Depends(require_read_access)` / `require_write_access` per endpoint. `documents.py` declares none. There is no global auth middleware — auth is strictly per-endpoint via FastAPI dependencies (see `web/app.py`, no auth middleware is registered; only `CORSMiddleware`).
- **Impact:** Anyone with network reachability to the HTTP server can upload arbitrary documents (which are chunked into memories and stored), list historical uploads, and mass-delete memories by tag — even when `API_KEY` and/or OAuth are configured. This also subverts the `require_admin_access` gates elsewhere, since `DELETE /api/documents/remove-by-tags` can purge arbitrary tags.
- **PoC:**
  ```bash
  curl -X DELETE 'http://host:8000/api/documents/remove-by-tags?tags=notes'
  curl -F 'file=@evil.pdf' -F 'tags=admin' http://host:8000/api/documents/upload
  ```
- **Fix:** Add `user: AuthenticationResult = Depends(require_write_access)` to all POST/DELETE routes and `Depends(require_read_access)` to the GET routes. Or register the router with a router-level dependency: `APIRouter(dependencies=[Depends(require_write_access)])` and downgrade selectively.

---

## High

### H-1: API key / OAuth token accepted via query string, logged by proxies

- **File:** `src/mcp_memory_service/web/oauth/middleware.py:354-369`.
- **Problem:** `get_current_user` accepts the API key as `?api_key=…` and the OAuth Bearer token as `?token=…`. Query-string secrets are logged by reverse proxies, CDN edge logs, browser history, `Referer` headers, and bookmark sync. Combined with `allow_methods=["*"]` CORS this also means a cross-origin form or `<img src>` with `api_key=...` in the URL can issue arbitrary GET/DELETE against the server.
- **Fix:** Remove the query-parameter fallback, or restrict it to a narrow SSE-only route and require the token be rotated/short-lived. At minimum, document it as deprecated and add a config flag `MCP_ALLOW_API_KEY_IN_QUERY=false` default.

### H-2: CORS `allow_methods=["*"]` + `allow_headers=["*"]` with no same-site cookie auth

- **File:** `src/mcp_memory_service/web/app.py:282-288`.
- **Problem:** When `CORS_ORIGINS` is explicitly set to a trusted list (not `*`), `allow_credentials=True` is applied with wildcards on methods/headers. Any browser origin in that allowlist can issue `DELETE`, `PUT`, etc. Because the query-parameter API-key path (see H-1) authenticates on URL alone, no preflight is triggered for simple requests, and CSRF is trivial against any user whose browser happens to be on a trusted origin. There is no CSRF token on state-changing endpoints.
- **Fix:** Constrain `allow_methods` to the methods actually used. Add a CSRF token on cookie-auth routes if cookie auth is introduced. Keep the current wildcard guard for `*` origin, and add a hard `raise ValueError` if an operator sets `CORS_ORIGINS=*` with `API_KEY` configured.

### H-3: External embedding API key written into module-level cache key

- **File:** `src/mcp_memory_service/storage/sqlite_vec.py:1021`, `cache_key = f"external_{external_api_url}_{external_model_name}_{external_api_key}"`.
- **Problem:** The plaintext API key is used as a dict key in `_MODEL_CACHE` (module-level). Anything that dumps `globals()`, the process heap, crash dumps, Sentry/APM snapshots, or diagnostic tooling enumerating cache contents leaks the key. It is also included in any error traceback that prints the cache key.
- **Fix:** Hash the key: `keyhash = hashlib.sha256(external_api_key.encode()).hexdigest()[:16]`, use `f"external_{url}_{model}_{keyhash}"`.

---

## Medium

### M-1: No rate limiting on any endpoint (verified)

- **Files:** `src/mcp_memory_service/web/app.py`, all routers under `web/api/`.
- **Verification:** `grep -r "slowapi\|Limiter\|fastapi_limiter\|@limiter" src/` returns zero matches. Only `httpx.Limits(max_connections=10…)` client-side pool sizing exists.
- **Problem:** Search / embedding / consolidation endpoints are CPU/GPU-intensive (they trigger ONNX inference). A single authenticated user can starve all others.
- **Fix:** Add per-IP and per-client-id rate limiting (e.g. `slowapi`). Apply stricter limits to `/api/search*`, `/api/documents/*`, `/api/consolidation/*`, and the ONNX quality-scoring paths.

### M-2: Server version/update endpoints return raw git stdout+stderr (verified)

- **File:** `src/mcp_memory_service/web/api/server.py:237, :251` — `VersionCheckResponse(..., error=fetch_output)` and `..., error=count_output)` where `fetch_output`/`count_output` are the raw captured stdout/stderr from `git fetch origin` / `git rev-list`.
- **Auth:** `require_admin_access` — compromised admin required, but still leaks host paths, remote URL state, git config, and partial filesystem layout to any admin-scoped OAuth client.
- **Fix:** Log full output server-side; return generic `{ "ok": false, "summary": "git fetch failed" }` on failure.

### M-3: Restart on Windows uses `[sys.executable] + sys.argv`

- **File:** `src/mcp_memory_service/web/api/server.py:171-173`.
- **Problem:** Re-launching with the original argv preserves whatever flags the process was started with. If the original argv contained operator-injected debug flags or attacker-controlled values (e.g., via a wrapper script that reads env), the restarted process inherits them. On Linux/Mac `os.execv` has the same property at `:177`. Admin-scoped but notable for defence-in-depth.
- **Fix:** Reconstruct argv from a known-good set: `[sys.executable, "-m", "mcp_memory_service.server"]` or a pinned config file. Log the exact argv before restart for forensics.

### M-4: Upload endpoint reads entire file into memory with no size cap (verified)

- **File:** `src/mcp_memory_service/web/api/documents.py:176` — `file_content = await file.read()` in both `/upload` and `/batch-upload` before any validation beyond extension allowlist.
- **Verification:** No `MAX_UPLOAD` / `MAX_FILE_SIZE` / `spool_max_size` / `Content-Length` check in the documents router. Existing `CLOUDFLARE_MAX_CONTENT_LENGTH` / `SQLITEVEC_MAX_CONTENT_LENGTH` are *per-memory-chunk*, applied after chunking — they do not bound the upload itself.
- **Problem:** A malicious multi-GB `.json` / `.csv` / `.pdf` exhausts memory. JSON/CSV loaders further read whole contents with `f.read()` then parse in one pass (no depth / row caps).
- **Fix:** Add an upload middleware that aborts on `Content-Length > MCP_MAX_UPLOAD_BYTES`, and stream `UploadFile` into `tempfile.SpooledTemporaryFile(max_size=…)` rather than `await file.read()`. In JSON loader, use a streaming / depth-limited parser. Cap CSV rows.

### M-5: Cloudflare API token embedded in exception-propagated context (downgraded on verification)

- **Files:** `src/mcp_memory_service/storage/cloudflare.py:188, :604` — `Authorization: Bearer {self.api_token}` built into the headers dict per request.
- **Verification:** Grep for `logger.*headers` in `cloudflare.py` returned zero matches. The headers dict itself is not directly logged. `httpx.HTTPStatusError` / `httpx.RequestError` stringification also does not include outbound headers by default.
- **Residual risk:** Uncaught exceptions bubble to `logger.error(f"...: {e}")` (e.g. `:995`, `:1411`). If a future library upgrade or a custom httpx transport ever reflects the request headers into `repr(exc)`, the token leaks. Defense-in-depth only.
- **Fix:** Add a sanitizer wrapper: `def _redact(msg): return msg.replace(self.api_token, "***")` and apply in all `logger.error` sites that include `{e}`. No current breach.

### M-6: CSV formula injection passthrough

- **File:** `src/mcp_memory_service/ingestion/csv_loader.py` — values beginning with `=`, `+`, `-`, `@` are stored verbatim as memory content. When memories are later exported and opened in Excel/Calc, formulas execute.
- **Impact:** Only hits if a downstream consumer opens exported memories in a spreadsheet — but the service does export. Medium because of that downstream path.
- **Fix:** Prefix suspicious cells with `'` during ingestion, or document export-safety caveat.

---

## Low

### L-1: Subprocess consumers use env-derived paths without validation

- **Files:** `src/mcp_memory_service/utils/gpu_detection.py:139, 179, 200`, `utils/system_detection.py:81, 164, 213`.
- **Problem:** `CUDA_HOME`, `ROCM_HOME`, etc. are joined into executable paths without `shutil.which` / allowlist. Local-only risk (attacker needs env-var control on the host).
- **Fix:** Resolve to `Path(...).resolve()` and check the target is within `/usr/local/cuda*` or `/opt/rocm*`; otherwise skip detection.

### L-2: Migration runner reads arbitrary filenames from caller

- **File:** `src/mcp_memory_service/storage/migration_runner.py:61` — `migration_path = self.migrations_dir / filename`.
- **Problem:** If any caller ever derives `filename` from untrusted input, `..`-style traversal executes arbitrary SQL. Current callers pass hardcoded names; flag as defensive hardening.
- **Fix:** `if ".." in filename or filename.startswith(("/", "\\")): raise ValueError(...)`; optionally SHA-pin migration files.

### L-3: Hardcoded `test-key-123` in distribution scripts

- **Files:** `scripts/utils/generate_personalized_claude_md.sh:9`, `scripts/backup/export_distributable_memories.sh:8`.
- **Problem:** These scripts emit a generated `CLAUDE.md` containing `Authorization: Bearer test-key-123` and `curl -k` (TLS verify disabled) as copy-paste instructions. Users following the README will then deploy with this exact key — predictable credential, globally known once the repo is public. `-k` also silently trains users to accept MITM.
- **Fix:** Replace literal with `${MCP_API_KEY:?MCP_API_KEY env var required}`; remove `-k`; regenerate with `--cacert` example. Add a `git grep` check in CI.

### L-4: `_MODEL_CACHE` is a module global across tenants

- **File:** `src/mcp_memory_service/storage/sqlite_vec.py:1021-1031`.
- **Problem:** If the server is ever multi-tenanted by configuration rewrite (changing `MCP_EXTERNAL_EMBEDDING_API_KEY` between requests), the cache persists the first key-model pair. Currently single-tenant, so low.
- **Fix:** Bind the cache to the storage instance or include a tenant identifier.

---

## Informational / positives

### I-1: Good primitives already in place

- API key comparison via `secrets.compare_digest` — `web/oauth/middleware.py:276`.
- ONNX model archive verified via SHA-256 before extraction, and extraction uses `_safe_tar_extract` against path-traversal tarballs — `embeddings/onnx_embeddings.py:110, :127`.
- TLS verification is not disabled anywhere in Python source (grep for `verify=False` returned zero hits).
- `_sanitize_log_value` helper is applied consistently in `services/memory_service.py` and `storage/cloudflare.py` for tag and user-input logging.
- PyJWT used for OAuth; JWT signing key/algorithm indirection is in `config.py`.
- sqlite_vec queries use `?`-parameterization; f-string SQL in `cloudflare.py` (`:1393`, `:1745`) interpolates only column-name literals produced by static `if key in updates:` gates — not attacker keys. Not exploitable as SQL injection; still worth migrating to explicit allowlist for readability.

### I-2: `db_utils.py:183` f-string `SELECT COUNT(*) FROM {table}` — not exploitable

- `table` is drawn from the internal `sqlite_master` scan on line 180, not user input. Informational only; quoting the identifier `f'SELECT COUNT(*) FROM "{table}"'` would harden it.

### I-3: Subprocess calls reviewed

- `ingestion/semtools_loader.py:186` — `create_subprocess_exec('semtools', 'parse', str(file_path))` uses list-form argv (no shell). `file_path` is validated via `Path.exists()` / `Path.is_file()` prior. External binary `semtools` still parses a user-supplied file — safety depends on that parser, not on shell escaping.
- `utils/http_server_manager.py:70` uses `Popen` with a hardcoded command list.
- `utils/gpu_detection.py`, `system_detection.py` — argv is hardcoded; only the PATH resolution leaks (see L-1).
- No instance of `shell=True` in source.

---

## Recommended triage order

1. **Fix C-1 immediately** — add auth dependencies to `web/api/documents.py`. Single-file patch, highest blast radius.
2. **H-1 / H-2 / H-3** — remove query-string API-key auth, tighten CORS `allow_methods`, hash external API key in cache key.
3. **M-1** — add `slowapi` with conservative defaults before any public deployment.
4. **M-4** — put a size cap on `UploadFile` in the documents router (ties to C-1 fix).
5. **M-5** — header redactor + exception-string sanitizer for Cloudflare backend.
6. Remainder as defense-in-depth during next hardening cycle.

## Out of scope / not reviewed

- `claude-hooks/` Node.js code was only sampled, not reviewed line-by-line.
- Third-party dependency CVEs (`pypdf`, `transformers`, `torch`, `aiohttp`) — run `pip-audit` / `safety` separately.
- Dashboard JS (`web/static/`) — not inspected for XSS sinks; documentation already notes it lacks test coverage.
- No dynamic testing / fuzzing was performed.
