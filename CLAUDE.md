# VAST Query Engine Debugger

CLI tool to test ADBC connectivity to a VAST database table. On failure, gathers cluster config via `vastpy` for diagnostics.

## Architecture

Single-file tool: `vast_qe_debugger.py`. Config via YAML file, env vars, or CLI args (priority: CLI > env > file).

## Key Technical Details

- ADBC query format: `SELECT * FROM "bucket/schema"."table" LIMIT 5` (bucket and schema joined with `/`)
- ADBC driver: `vastdb-adbc-driver-v0.0.13-linux-amd64` from GitHub, stored at `~/.local/share/vast_qe_debugger/driver/libvastdb_adbc.so`
- Driver log: `~/.local/share/VastDbDriver/vastdb_driver.log` (controlled by `RUST_LOG` env var)
- Config keys are lowercase in YAML (e.g., `vastqe_endpoint`, `bucket_name`). Env vars map to uppercase (`VASTDB_ENDPOINT`).
- `vastqe_endpoint` can include port (e.g., `http://172.200.203.213:80`)

## Vastpy API Patterns

- `VASTClient(address=...)` expects bare host/IP (no `https://` scheme) — code strips it automatically
- View's `bucket` field matches `bucket_name` config (not `path` or `name`)
- Schema's `database_name` field links to the bucket/db name
- User lookup: `client.users.query.get(username=display_name, context='aggregated', tenant_id=...)` returns full user with access keys
- User display name from: `client.users.names.get(prefix=login_name, tenant_id=...)`
- S3/identity policies are under `client.s3policies`
- `access_keys` on users is a list of `[key_id, status, source, date]` tuples

## Dependencies

`adbc-driver-manager`, `pyarrow`, `pyyaml`, `vastpy`
