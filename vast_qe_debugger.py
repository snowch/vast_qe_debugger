#!/usr/bin/env python3
"""VAST Query Engine Debugger - Test ADBC connectivity and gather cluster diagnostics."""

import argparse
import io
import json
import logging
import os
import platform
import re
import sys
import textwrap
import time
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path

__version__ = "0.1.0"

DRIVER_URL = (
    "https://github.com/vast-data/vastdb-adbc-driver/releases/download/"
    "vastdb-adbc-driver-v0.0.13-linux-amd64/vastdb-adbc-driver-v0.0.13-linux-amd64.zip"
)
DRIVER_DIR = Path.home() / ".local" / "share" / "vast_qe_debugger" / "driver"
DRIVER_LOG_PATH = Path.home() / ".local" / "share" / "VastDbDriver" / "vastdb_driver.log"
DRIVER_SO_NAME = "libvastdb_adbc.so"

log = logging.getLogger("vast_qe_debugger")


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

ADBC_KEYS = [
    "vastqe_endpoint",
    "aws_access_key_id",
    "aws_secret_access_key",
    "bucket_name",
    "schema_name",
    "table_name",
    "vast_adbc_driver_path",
    "rust_log",
]

VASTPY_KEYS = [
    "vms_address",
    "vms_user",
    "vms_password",
    "vms_token",
]

SECRET_KEYS = {"aws_secret_access_key", "vms_password", "vms_token"}


def redact(key, value):
    """Redact secret values for display."""
    if value and key in SECRET_KEYS:
        return value[:4] + "****" if len(value) > 4 else "****"
    return value


def load_config(args):
    """Merge config from CLI args > env vars > config file. Returns a dict."""
    cfg = {}

    # 1. Config file (lowest priority)
    config_path = getattr(args, "config", None)
    if config_path and os.path.isfile(config_path):
        import yaml

        with open(config_path) as f:
            data = yaml.safe_load(f) or {}
        adbc_section = data.get("adbc") or {}
        vastpy_section = data.get("vastpy") or {}
        for key in ADBC_KEYS:
            val = adbc_section.get(key)
            if val is not None:
                cfg[key] = str(val)
        for key in VASTPY_KEYS:
            val = vastpy_section.get(key)
            if val is not None:
                cfg[key] = str(val)

    # 2. Environment variables (medium priority, mapped from UPPER_CASE)
    for key in ADBC_KEYS + VASTPY_KEYS:
        env_name = "VASTDB_ENDPOINT" if key == "vastqe_endpoint" else key.upper()
        env_val = os.environ.get(env_name)
        if env_val:
            cfg[key] = env_val

    # 3. CLI args (highest priority)
    for key in ADBC_KEYS + VASTPY_KEYS:
        cli_val = getattr(args, key.lower(), None)
        if cli_val is not None:
            cfg[key] = cli_val

    return cfg


def validate_adbc_config(cfg):
    """Return list of missing required ADBC parameters."""
    required = [
        "vastqe_endpoint",
        "aws_access_key_id",
        "aws_secret_access_key",
        "bucket_name",
        "schema_name",
        "table_name",
    ]
    return [k for k in required if not cfg.get(k)]


# ---------------------------------------------------------------------------
# ADBC Driver Management
# ---------------------------------------------------------------------------

def find_driver(cfg):
    """Locate the ADBC driver .so file. Returns path or None."""
    # 1. Explicit path from config
    explicit = cfg.get("vast_adbc_driver_path")
    if explicit and os.path.isfile(explicit):
        return explicit

    # 2. Default download directory
    default_path = DRIVER_DIR / DRIVER_SO_NAME
    if default_path.is_file():
        return str(default_path)

    return None


def download_driver():
    """Download and extract the ADBC driver. Returns path to .so."""
    DRIVER_DIR.mkdir(parents=True, exist_ok=True)
    dest = DRIVER_DIR / DRIVER_SO_NAME

    print(f"Downloading ADBC driver from:\n  {DRIVER_URL}")
    try:
        req = urllib.request.Request(DRIVER_URL, headers={"User-Agent": "vast_qe_debugger"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = resp.read()
    except Exception as exc:
        print(f"ERROR: Failed to download driver: {exc}", file=sys.stderr)
        return None

    print(f"Extracting to {DRIVER_DIR} ...")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            # Find the .so inside the zip
            so_files = [n for n in zf.namelist() if n.endswith(".so")]
            if not so_files:
                print("ERROR: No .so file found in driver archive.", file=sys.stderr)
                return None
            zf.extract(so_files[0], path=str(DRIVER_DIR))
            extracted = DRIVER_DIR / so_files[0]
            if extracted != dest:
                extracted.rename(dest)
            os.chmod(dest, 0o755)
    except Exception as exc:
        print(f"ERROR: Failed to extract driver: {exc}", file=sys.stderr)
        return None

    print(f"Driver installed: {dest}")
    return str(dest)


def ensure_driver(cfg):
    """Find or download the driver. Returns path or exits."""
    path = find_driver(cfg)
    if path:
        log.info("Using driver: %s", path)
        return path

    print("ADBC driver not found. Use --download-driver to fetch it.")
    print(f"  Expected location: {DRIVER_DIR / DRIVER_SO_NAME}")
    sys.exit(1)


# ---------------------------------------------------------------------------
# ADBC Test
# ---------------------------------------------------------------------------

def read_driver_log_tail(lines=50):
    """Return the last N lines of the ADBC driver log, or empty string."""
    if not DRIVER_LOG_PATH.is_file():
        return ""
    try:
        text = DRIVER_LOG_PATH.read_text(errors="replace")
        return "\n".join(text.splitlines()[-lines:])
    except Exception:
        return ""


def _diagnose_columns(conn, fqtn):
    """
    When SELECT * fails, test each column individually to identify which ones
    cause errors. Returns (failing_columns, passing_columns, schema_fields) or
    None if schema introspection fails.
    """
    try:
        cursor = conn.cursor()
        cursor.execute(f'SELECT * FROM {fqtn} LIMIT 0')
        schema = cursor.fetch_arrow_table().schema
    except Exception:
        return None

    fields = [(f.name, str(f.type)) for f in schema]
    failing = []
    passing = []

    for col_name, col_type in fields:
        try:
            cursor = conn.cursor()
            cursor.execute(f'SELECT "{col_name}" FROM {fqtn} LIMIT 1')
            cursor.fetch_arrow_table()
            passing.append((col_name, col_type))
        except Exception:
            failing.append((col_name, col_type))

    return failing, passing, fields


KNOWN_ISSUES = {
    "timestamp_tz": {
        "type_pattern": "timestamp",
        "tz_required": True,
        "jira": "ORION-288279",
        "summary": "QueryEngine: Timestamp with timezone is not supported",
        "fixed_in": "5.4.1",
    },
}


def _check_known_issues(failing_columns):
    """Check failing columns against known issues. Returns list of matched issues."""
    matched = []
    for col_name, col_type in failing_columns:
        for issue_id, issue in KNOWN_ISSUES.items():
            if issue["type_pattern"] in col_type:
                if issue.get("tz_required") and "tz=" not in col_type:
                    continue
                if issue not in matched:
                    matched.append(issue)
    return matched


def run_adbc_test(cfg, driver_path):
    """
    Attempt ADBC connection and query.
    Returns (success: bool, result_text: str, error_text: str).
    """
    try:
        import adbc_driver_manager.dbapi
    except ImportError:
        return False, "", "adbc_driver_manager not installed. Run: pip install adbc-driver-manager pyarrow"

    # Set RUST_LOG if configured
    rust_log = cfg.get("rust_log")
    if rust_log:
        os.environ["RUST_LOG"] = rust_log

    endpoint = cfg["vastqe_endpoint"]
    access_key = cfg["aws_access_key_id"]
    secret_key = cfg["aws_secret_access_key"]
    bucket = cfg["bucket_name"]
    schema = cfg["schema_name"]
    table = cfg["table_name"]

    query = f'SELECT * FROM "{bucket}/{schema}"."{table}" LIMIT 5'
    fqtn = f'"{bucket}/{schema}"."{table}"'
    log.info("Running query: %s", query)

    try:
        conn = adbc_driver_manager.dbapi.connect(
            driver=driver_path,
            db_kwargs={
                "vast.db.endpoint": endpoint,
                "vast.db.access_key": access_key,
                "vast.db.secret_key": secret_key,
            },
        )
    except Exception as exc:
        return False, "", f"Connection failed: {exc}"

    try:
        with conn:
            cursor = conn.cursor()
            cursor.execute(query)
            table_result = cursor.fetch_arrow_table()
            result_str = table_result.to_pandas().to_string()
            row_count = len(table_result)
            return True, f"Query returned {row_count} row(s):\n{result_str}", ""
    except Exception as exc:
        error_msg = f"Query failed: {exc}"

        # Diagnose which columns are causing the failure
        try:
            diag_conn = adbc_driver_manager.dbapi.connect(
                driver=driver_path,
                db_kwargs={
                    "vast.db.endpoint": endpoint,
                    "vast.db.access_key": access_key,
                    "vast.db.secret_key": secret_key,
                },
            )
            with diag_conn:
                result = _diagnose_columns(diag_conn, fqtn)
                if result:
                    failing, passing, fields = result
                    if failing:
                        error_msg += "\n\n--- Column Diagnosis ---"
                        error_msg += f"\nTable has {len(fields)} columns. Tested each individually:"
                        error_msg += f"\n  Passing: {len(passing)}, Failing: {len(failing)}"
                        for col_name, col_type in failing:
                            error_msg += f"\n  FAIL: {col_name} ({col_type})"
                        known = _check_known_issues(failing)
                        if known:
                            error_msg += "\n\n--- Known Issues Matched ---"
                            for issue in known:
                                error_msg += (
                                    f"\n  {issue['jira']}: {issue['summary']}"
                                    f"\n  Fixed in: {issue['fixed_in']}"
                                )
                                failing_names = [c for c, t in failing if issue["type_pattern"] in t]
                                error_msg += f"\n  Affected columns: {', '.join(failing_names)}"
                                working_names = [c for c, _ in passing]
                                if working_names:
                                    error_msg += (
                                        f"\n  Workaround: exclude timestamp columns from SELECT, e.g.:"
                                        f"\n  SELECT {', '.join(working_names)} FROM {fqtn} LIMIT 5"
                                    )
        except Exception:
            pass  # Column diagnosis is best-effort

        return False, "", error_msg


# ---------------------------------------------------------------------------
# Vastpy Diagnostics
# ---------------------------------------------------------------------------

def create_vast_client(cfg):
    """Create and return a VASTClient from config."""
    from vastpy import VASTClient

    address = cfg.get("vms_address", "")
    if not address:
        raise ValueError("vms_address is required for vastpy diagnostics")
    # Strip scheme and trailing slash — vastpy expects bare host/IP
    address = re.sub(r"https?://", "", address).strip("/")

    token = cfg.get("vms_token")
    if token:
        return VASTClient(address=address, token=token)

    user = cfg.get("vms_user")
    password = cfg.get("vms_password")
    if user and password:
        return VASTClient(address=address, user=user, password=password)

    raise ValueError("VMS_TOKEN or VMS_USER+VMS_PASSWORD required for vastpy diagnostics")


ALLOW_ALL_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Sid": "Allow Everything",
        "Action": "*",
        "Effect": "Allow",
        "Resource": "*",
    }],
})


def gather_diagnostic(client, name, api_call):
    """Call an API safely, return (name, data_or_error, success)."""
    try:
        result = api_call()
        # vastpy returns requests.Response objects; parse JSON
        if hasattr(result, "json"):
            data = result.json()
        else:
            data = result
        return name, data, True
    except Exception as exc:
        return name, str(exc), False


def test_policy_swap(cfg, driver_path):
    """Temporarily set allow-all policy, re-run query, then revert. Returns result summary."""
    try:
        client = create_vast_client(cfg)
    except Exception as exc:
        return f"Cannot connect to VMS: {exc}"

    bucket = cfg.get("bucket_name", "")
    access_key = cfg.get("aws_access_key_id", "")

    # Find the user and their directly-attached policy
    # 1. Get bucket owner from view
    _, views_data, ok = gather_diagnostic(client, "views", lambda: client.views.get())
    if not ok or not isinstance(views_data, list):
        return "Could not retrieve views from VMS"

    owner = ""
    tenant_id = 1
    for v in views_data:
        if v.get("bucket") == bucket:
            owner = v.get("bucket_owner", "")
            tenant_id = v.get("tenant_id", 1)
            break
    if not owner:
        return f"No view with bucket '{bucket}' found"

    # 2. Resolve display name
    owner_login = owner.split("@")[0] if "@" in owner else owner
    _, names_data, ok = gather_diagnostic(
        client, "names",
        lambda: client.users.names.get(prefix=owner_login, tenant_id=tenant_id)
    )
    if not ok or not names_data:
        return f"Could not resolve user '{owner_login}'"

    display_name = names_data[0].get("name") or names_data[0].get("value")

    # 3. Get user's policy IDs
    _, user_data, ok = gather_diagnostic(
        client, "user",
        lambda: client.users.query.get(username=display_name, context="aggregated", tenant_id=tenant_id)
    )
    if not ok or not isinstance(user_data, dict):
        return f"Could not query user '{display_name}'"

    policy_ids = user_data.get("s3_policies_ids", [])
    if not policy_ids:
        return f"User '{display_name}' has no S3 policies to test"

    # Use the first policy for the swap test
    target_pid = policy_ids[0]
    _, orig_policy_data, ok = gather_diagnostic(
        client, "policy",
        lambda: client.s3policies[target_pid].get()
    )
    if not ok:
        return f"Could not read policy {target_pid}"

    orig_policy_str = orig_policy_data.get("policy", "")
    policy_name = orig_policy_data.get("name", str(target_pid))

    print(f"  Saving original policy '{policy_name}' (id={target_pid})")
    print(f"  Setting allow-all policy ...")

    # 4. Swap to allow-all
    try:
        client.s3policies[target_pid].patch(policy=ALLOW_ALL_POLICY)
    except Exception as exc:
        return f"Failed to update policy: {exc}"

    # 5. Wait for policy to propagate, then re-run the query
    print(f"  Waiting for policy to propagate ...")
    time.sleep(5)
    print(f"  Re-running ADBC query ...")
    success, result_text, error_text = run_adbc_test(cfg, driver_path)

    # 6. Revert
    print(f"  Reverting to original policy ...")
    try:
        client.s3policies[target_pid].patch(policy=orig_policy_str)
    except Exception as exc:
        print(f"  WARNING: Failed to revert policy! Manual fix needed: {exc}")

    # 7. Report
    if success:
        return (
            f"POLICY IS THE ISSUE. Query succeeded with allow-all policy.\n"
            f"  Result: {result_text}\n"
            f"  The original policy '{policy_name}' is too restrictive.\n"
            f"  Original policy has been restored."
        )
    else:
        return (
            f"Policy is NOT the issue. Query still failed with allow-all policy.\n"
            f"  Error: {error_text}\n"
            f"  Original policy has been restored."
        )


def gather_all_diagnostics(cfg):
    """Connect to VMS and gather all diagnostics. Returns dict of results."""
    try:
        client = create_vast_client(cfg)
    except ImportError:
        return {"error": "vastpy not installed. Run: pip install vastpy"}
    except Exception as exc:
        return {"error": f"Failed to connect to VMS: {exc}"}

    calls = [
        ("vippools", lambda: client.vippools.get()),
        ("views", lambda: client.views.get(
            fields="path,bucket,protocols,s3_versioning,tenant_name,policy,qos_policy,alias"
        )),
        ("schemas", lambda: client.schemas.get()),
        ("users", lambda: client.users.get()),
        ("dns", lambda: client.dns.get()),
        ("clusters", lambda: client.clusters.get()),
    ]

    results = {}
    for name, api_call in calls:
        label, data, success = gather_diagnostic(client, name, api_call)
        results[label] = {"data": data, "success": success}

    return results


def gather_relevant_config(cfg):
    """Gather only the config objects relevant to the ADBC parameters as JSON."""
    try:
        client = create_vast_client(cfg)
    except ImportError:
        return {"error": "vastpy not installed. Run: pip install vastpy"}
    except Exception as exc:
        return {"error": f"Failed to connect to VMS: {exc}"}

    bucket = cfg.get("bucket_name", "")
    endpoint = cfg.get("vastqe_endpoint", "")
    endpoint_host = re.sub(r"https?://", "", endpoint).split(":")[0].strip("/")
    access_key = cfg.get("aws_access_key_id", "")

    result = {}

    # View matching bucket
    _, views_data, ok = gather_diagnostic(client, "views", lambda: client.views.get())
    if ok and isinstance(views_data, list):
        for v in views_data:
            if v.get("bucket") == bucket:
                result["view"] = v
                # Fetch the view's policy by name/id
                policy_id = v.get("policy_id") or v.get("policy")
                if policy_id:
                    _, policy_data, pol_ok = gather_diagnostic(
                        client, "viewpolicy",
                        lambda: client.viewpolicies[policy_id].get()
                    )
                    if pol_ok:
                        result["view_policy"] = policy_data
                break

    # VIP pool containing the endpoint
    _, pools_data, ok = gather_diagnostic(client, "vippools", lambda: client.vippools.get())
    if ok and isinstance(pools_data, list):
        for pool in pools_data:
            for ip_range in pool.get("ip_ranges", []):
                if isinstance(ip_range, list) and len(ip_range) == 2:
                    if _ip_in_range(endpoint_host, ip_range[0], ip_range[1]):
                        result["vippool"] = pool
                        break
            if "vippool" in result:
                break

    # User lookup via bucket_owner using users/query/ (aggregated view with access keys)
    if "view" in result:
        owner = result["view"].get("bucket_owner", "")
        # users/names/ gives us the display name for users/query/
        owner_login = owner.split("@")[0] if "@" in owner else owner
        if owner_login:
            _, names_data, names_ok = gather_diagnostic(
                client, "user_names",
                lambda: client.users.names.get(prefix=owner_login, tenant_id=result["view"].get("tenant_id", 1))
            )
            display_name = None
            if names_ok and isinstance(names_data, list) and names_data:
                display_name = names_data[0].get("name") or names_data[0].get("value")

            if display_name:
                _, user_data, user_ok = gather_diagnostic(
                    client, "user_query",
                    lambda: client.users.query.get(
                        username=display_name,
                        context="aggregated",
                        tenant_id=result["view"].get("tenant_id", 1)
                    )
                )
                if user_ok and isinstance(user_data, dict):
                    result["user"] = user_data
                    # Fetch full policy details for the user's s3_policies_ids
                    policy_ids = set(user_data.get("s3_policies_ids", []))
                    if policy_ids:
                        policies = []
                        for pid in policy_ids:
                            _, pdata, pok = gather_diagnostic(
                                client, f"s3policy-{pid}",
                                lambda pid=pid: client.s3policies[pid].get()
                            )
                            if pok:
                                # Pretty-print embedded JSON policy strings
                                if isinstance(pdata.get("policy"), str):
                                    try:
                                        pdata["policy"] = json.dumps(json.loads(pdata["policy"]), indent=2)
                                    except (json.JSONDecodeError, TypeError):
                                        pass
                                policies.append(pdata)
                        if policies:
                            result["s3_policies"] = policies

    return result


# ---------------------------------------------------------------------------
# Automated Analysis
# ---------------------------------------------------------------------------

def _ip_to_int(ip_str):
    """Convert dotted IPv4 string to integer for range comparison."""
    try:
        parts = [int(p) for p in ip_str.split(".")]
        if len(parts) != 4:
            return None
        return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
    except (ValueError, AttributeError):
        return None


def _ip_in_range(ip_str, start_str, end_str):
    """Check if ip_str falls within [start_str, end_str] inclusive."""
    ip = _ip_to_int(ip_str)
    start = _ip_to_int(start_str)
    end = _ip_to_int(end_str)
    if ip is None or start is None or end is None:
        return False
    return start <= ip <= end


def analyze_diagnostics(cfg, diagnostics):
    """Cross-reference diagnostics against ADBC config. Returns list of findings."""
    findings = []

    endpoint = cfg.get("vastqe_endpoint", "")
    bucket = cfg.get("bucket_name", "")
    schema = cfg.get("schema_name", "")

    # Extract IP/hostname from endpoint
    endpoint_host = re.sub(r"https?://", "", endpoint).split(":")[0].strip("/")

    # Check 1: VIP pools have IPs
    vippools = diagnostics.get("vippools", {})
    if vippools.get("success") and isinstance(vippools["data"], list):
        pools_with_ips = []
        endpoint_found_in_pool = None
        for pool in vippools["data"]:
            pool_name = pool.get("name", "unknown")
            ips = pool.get("ip_ranges", [])
            if ips:
                pools_with_ips.append(pool_name)
            # Check if endpoint IP falls in any pool's range
            for ip_range in ips:
                if isinstance(ip_range, list) and len(ip_range) == 2:
                    if _ip_in_range(endpoint_host, ip_range[0], ip_range[1]):
                        endpoint_found_in_pool = pool_name
                elif isinstance(ip_range, str) and endpoint_host == ip_range:
                    endpoint_found_in_pool = pool_name

        if pools_with_ips:
            findings.append(("PASS", f"VIP pool(s) with IPs assigned: {', '.join(pools_with_ips)}"))
        else:
            findings.append(("FAIL", "No VIP pools have IP ranges assigned"))

        if endpoint_host:
            if endpoint_found_in_pool:
                findings.append(("PASS", f"Endpoint host {endpoint_host} found in VIP pool '{endpoint_found_in_pool}'"))
            else:
                findings.append(("WARN", f"Endpoint host {endpoint_host} not found in any VIP pool IP range"))
    elif vippools.get("success") is False:
        findings.append(("FAIL", f"Could not retrieve VIP pools: {vippools.get('data', 'unknown error')}"))

    # Check 2: View with matching bucket exists with S3 protocol
    # BUCKET_NAME maps to the "bucket" attribute on a view (the DB name)
    views = diagnostics.get("views", {})
    if views.get("success") and isinstance(views["data"], list):
        bucket_view = None
        for view in views["data"]:
            if view.get("bucket") == bucket:
                bucket_view = view
                break

        if bucket_view:
            protocols = bucket_view.get("protocols", [])
            protocol_str = str(protocols)
            view_path = bucket_view.get("path", "")
            if "S3" in protocol_str.upper():
                findings.append(("PASS", f"View '{view_path}' has bucket '{bucket}' with S3 protocol enabled"))
            else:
                findings.append(("FAIL", f"View '{view_path}' has bucket '{bucket}' but S3 protocol not enabled (protocols: {protocols})"))
        else:
            findings.append(("FAIL", f"No view with bucket '{bucket}' found"))
    elif views.get("success") is False:
        findings.append(("FAIL", f"Could not retrieve views: {views.get('data', 'unknown error')}"))

    # Check 3: Schema exists under the bucket (database_name is the bucket/db)
    schemas = diagnostics.get("schemas", {})
    if schemas.get("success") and isinstance(schemas["data"], list):
        schema_found = False
        for s in schemas["data"]:
            s_name = s.get("name", "")
            s_db = s.get("database_name", "")
            if s_name == schema:
                schema_found = True
                if s_db == bucket:
                    findings.append(("PASS", f"Schema '{schema}' exists under database '{bucket}'"))
                else:
                    findings.append(("WARN", f"Schema '{schema}' exists but under database '{s_db}', not '{bucket}'"))
                break

        if not schema_found:
            findings.append(("FAIL", f"Schema '{schema}' not found in cluster"))
    elif schemas.get("success") is False:
        findings.append(("FAIL", f"Could not retrieve schemas: {schemas.get('data', 'unknown error')}"))

    # Check 4: Cluster health
    clusters = diagnostics.get("clusters", {})
    if clusters.get("success") and isinstance(clusters["data"], list):
        for cluster in clusters["data"]:
            name = cluster.get("name", "unknown")
            state = cluster.get("state", cluster.get("leader_state", "unknown"))
            findings.append(("PASS" if state else "WARN", f"Cluster '{name}' state: {state}"))
    elif clusters.get("success") is False:
        findings.append(("FAIL", f"Could not retrieve cluster info: {clusters.get('data', 'unknown error')}"))

    return findings


# ---------------------------------------------------------------------------
# Report Generation
# ---------------------------------------------------------------------------

def format_report(cfg, adbc_result, diagnostics, findings, driver_log_tail):
    """Generate the structured diagnostic report."""
    lines = []
    sep = "=" * 70

    lines.append(sep)
    lines.append("VAST Query Engine Debugger - Diagnostic Report")
    lines.append(f"Generated: {datetime.now().isoformat()}")
    lines.append(f"Host: {platform.node()}")
    lines.append(f"Python: {platform.python_version()}")
    lines.append(sep)

    # Config summary (secrets redacted)
    lines.append("\n--- Configuration Summary ---")
    for key in ADBC_KEYS + VASTPY_KEYS:
        val = cfg.get(key, "")
        if val:
            lines.append(f"  {key}: {redact(key, val)}")
    lines.append("")

    # ADBC test result
    lines.append("--- ADBC Connection Test ---")
    if adbc_result is None:
        lines.append("  Skipped (--diagnostics-only)")
    else:
        success, result_text, error_text = adbc_result
        if success:
            lines.append("  Status: SUCCESS")
            lines.append(f"  {result_text}")
        else:
            lines.append("  Status: FAILED")
            lines.append(f"  Error: {error_text}")
    lines.append("")

    # Driver log tail
    if driver_log_tail:
        lines.append("--- ADBC Driver Log (last 50 lines) ---")
        lines.append(driver_log_tail)
        lines.append("")

    # Cluster diagnostics
    if diagnostics and "error" not in diagnostics:
        lines.append("--- Cluster Diagnostics (vastpy) ---")
        for name, info in diagnostics.items():
            status = "OK" if info.get("success") else "ERROR"
            lines.append(f"\n  [{name}] ({status})")
            data = info.get("data")
            if isinstance(data, (list, dict)):
                formatted = json.dumps(data, indent=4, default=str)
                for line in formatted.splitlines():
                    lines.append(f"    {line}")
            else:
                lines.append(f"    {data}")
        lines.append("")
    elif diagnostics and "error" in diagnostics:
        lines.append("--- Cluster Diagnostics (vastpy) ---")
        lines.append(f"  {diagnostics['error']}")
        lines.append("")

    # Automated analysis
    if findings:
        lines.append("--- Automated Analysis ---")
        for status, msg in findings:
            lines.append(f"  [{status}] {msg}")
        lines.append("")

    lines.append(sep)
    lines.append("End of report")
    lines.append(sep)

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        description="VAST Query Engine Debugger - Test ADBC connectivity and gather cluster diagnostics.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Configuration priority: CLI arguments > environment variables > config file (YAML)

            Examples:
              %(prog)s --config config.yaml
              %(prog)s --vastqe-endpoint http://10.0.0.1 --bucket-name mybucket --schema-name myschema --table-name mytable
              %(prog)s --download-driver
              %(prog)s --diagnostics-only --config config.yaml
        """),
    )

    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--config", metavar="FILE", help="Path to YAML config file")
    parser.add_argument("--download-driver", action="store_true", help="Download the ADBC driver if not present")
    parser.add_argument("--diagnostics-only", action="store_true", help="Skip ADBC test, only gather vastpy diagnostics")
    parser.add_argument("--gather-diagnostics", action="store_true", help="Gather query diagnostics and VMS setup, output as YAML")
    parser.add_argument("--test-policy", action="store_true",
                        help="Temporarily set allow-all identity policy, re-run query, then revert. Tests if failure is policy-related.")
    parser.add_argument("--output", metavar="FILE", help="Write report to file")
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")

    adbc_group = parser.add_argument_group("ADBC connection")
    adbc_group.add_argument("--vastqe-endpoint", dest="vastqe_endpoint", metavar="URL", help="VAST query engine endpoint")
    adbc_group.add_argument("--aws-access-key-id", dest="aws_access_key_id", metavar="KEY", help="AWS access key ID")
    adbc_group.add_argument("--aws-secret-access-key", dest="aws_secret_access_key", metavar="KEY", help="AWS secret access key")
    adbc_group.add_argument("--bucket-name", dest="bucket_name", metavar="NAME", help="S3 bucket name")
    adbc_group.add_argument("--schema-name", dest="schema_name", metavar="NAME", help="Database schema name")
    adbc_group.add_argument("--table-name", dest="table_name", metavar="NAME", help="Table name")
    adbc_group.add_argument("--vast-adbc-driver-path", dest="vast_adbc_driver_path", metavar="PATH", help="Path to ADBC driver .so")
    adbc_group.add_argument("--rust-log", dest="rust_log", metavar="LEVEL", help="ADBC driver log level (DEBUG, TRACE, INFO)")

    vastpy_group = parser.add_argument_group("Vastpy diagnostics")
    vastpy_group.add_argument("--vms-address", dest="vms_address", metavar="HOST", help="VMS hostname or IP")
    vastpy_group.add_argument("--vms-user", dest="vms_user", metavar="USER", help="VMS username")
    vastpy_group.add_argument("--vms-password", dest="vms_password", metavar="PASS", help="VMS password")
    vastpy_group.add_argument("--vms-token", dest="vms_token", metavar="TOKEN", help="VMS API token (VAST 5.3+)")

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    # Logging
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    # Handle --download-driver
    if args.download_driver:
        path = download_driver()
        if path:
            print(f"\nDriver ready at: {path}")
            sys.exit(0)
        else:
            sys.exit(1)

    # Load merged config
    cfg = load_config(args)
    log.debug("Merged config: %s", {k: redact(k, v) for k, v in cfg.items()})

    # Handle --gather-diagnostics
    if args.gather_diagnostics:
        import yaml

        # Use literal block style for multiline strings (pretty-printed JSON policies)
        class LiteralStr(str):
            pass

        def _literal_representer(dumper, data):
            return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")

        yaml.add_representer(LiteralStr, _literal_representer)

        # Query diagnostics
        query_diag = {}
        missing = validate_adbc_config(cfg)
        if not missing:
            bucket = cfg["bucket_name"]
            schema = cfg["schema_name"]
            table = cfg["table_name"]
            query_diag["endpoint"] = cfg["vastqe_endpoint"]
            query_diag["bucket_name"] = bucket
            query_diag["schema_name"] = schema
            query_diag["table_name"] = table
            query_diag["aws_access_key_id"] = cfg["aws_access_key_id"]
            query_diag["query"] = f'SELECT * FROM "{bucket}/{schema}"."{table}" LIMIT 5'

            # ADBC driver version
            driver_path = find_driver(cfg)
            query_diag["adbc_driver"] = driver_path or "not found"
            try:
                import adbc_driver_manager
                query_diag["adbc_driver_manager_version"] = adbc_driver_manager.__version__
            except (ImportError, AttributeError):
                query_diag["adbc_driver_manager_version"] = "not installed"

            # Generate reproducible ADBC Python code snippet
            query_str = f'SELECT * FROM "{bucket}/{schema}"."{table}" LIMIT 5'
            query_diag["adbc_code"] = (
                f"import adbc_driver_manager.dbapi\n"
                f"\n"
                f"conn = adbc_driver_manager.dbapi.connect(\n"
                f"    driver=\"{driver_path or '/path/to/libvastdb_adbc.so'}\",\n"
                f"    db_kwargs={{\n"
                f"        \"vast.db.endpoint\": \"{cfg['vastqe_endpoint']}\",\n"
                f"        \"vast.db.access_key\": \"{cfg['aws_access_key_id']}\",\n"
                f"        \"vast.db.secret_key\": \"{redact('aws_secret_access_key', cfg['aws_secret_access_key'])}\",\n"
                f"    }},\n"
                f")\n"
                f"cursor = conn.cursor()\n"
                f"cursor.execute('{query_str}')\n"
                f"table = cursor.fetch_arrow_table()\n"
                f"print(table.to_pandas())"
            )

            # Run the query
            if driver_path:
                success, result_text, error_text = run_adbc_test(cfg, driver_path)
                query_diag["status"] = "SUCCESS" if success else "FAILED"
                if success:
                    query_diag["response"] = result_text
                else:
                    query_diag["error"] = error_text

        # VMS setup
        relevant = gather_relevant_config(cfg)
        if "error" in relevant:
            print(f"ERROR: {relevant['error']}", file=sys.stderr)
            sys.exit(1)

        # Convert multiline strings to literal block style
        def _literalize(obj):
            if isinstance(obj, dict):
                return {k: _literalize(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [_literalize(v) for v in obj]
            if isinstance(obj, str) and "\n" in obj:
                return LiteralStr(obj)
            return obj

        top = {}
        if query_diag:
            top["query_diagnostics"] = _literalize(query_diag)
        top["vms_setup"] = _literalize(relevant)
        output = yaml.dump(top, default_flow_style=False, sort_keys=False, width=120)
        if args.output:
            Path(args.output).write_text(output)
            print(f"Config written to: {args.output}")
        else:
            print(output)
        sys.exit(0)

    diagnostics_only = args.diagnostics_only
    adbc_result = None
    driver_log_tail = ""
    diagnostics = {}
    findings = []

    # ADBC test
    if not diagnostics_only:
        missing = validate_adbc_config(cfg)
        if missing:
            print(f"ERROR: Missing required ADBC parameters: {', '.join(missing)}", file=sys.stderr)
            print("Provide them via CLI args, environment variables, or config file.", file=sys.stderr)
            sys.exit(1)

        driver_path = ensure_driver(cfg)
        print(f"Using ADBC driver: {driver_path}")
        print(f"Connecting to {cfg['vastqe_endpoint']} ...")
        print(f"Query: SELECT * FROM \"{cfg['bucket_name']}/{cfg['schema_name']}\".\"{cfg['table_name']}\" LIMIT 5\n")

        success, result_text, error_text = run_adbc_test(cfg, driver_path)
        adbc_result = (success, result_text, error_text)

        if success:
            print(f"SUCCESS: {result_text}")
            if not args.output:
                sys.exit(0)
        else:
            print(f"FAILED: {error_text}\n")
            driver_log_tail = read_driver_log_tail()

            # --test-policy: swap to allow-all, re-test, revert
            if args.test_policy and cfg.get("vms_address"):
                print("--- Policy Test ---")
                result = test_policy_swap(cfg, driver_path)
                print(f"  {result}\n")

    # Vastpy diagnostics (on failure or --diagnostics-only)
    has_vastpy_creds = cfg.get("vms_address") and (
        cfg.get("vms_token") or (cfg.get("vms_user") and cfg.get("vms_password"))
    )

    if has_vastpy_creds:
        print("Gathering cluster diagnostics via vastpy ...")
        diagnostics = gather_all_diagnostics(cfg)

        if "error" not in diagnostics:
            findings = analyze_diagnostics(cfg, diagnostics)
            print("Diagnostics gathered successfully.\n")
        else:
            print(f"Diagnostics error: {diagnostics['error']}\n")
    else:
        if not diagnostics_only:
            print("No vastpy credentials configured. Skipping cluster diagnostics.")
            print("Set VMS_ADDRESS and VMS_TOKEN (or VMS_USER+VMS_PASSWORD) for diagnostics.\n")
        else:
            print("ERROR: --diagnostics-only requires vastpy credentials.", file=sys.stderr)
            sys.exit(1)

    # Generate report
    report = format_report(cfg, adbc_result, diagnostics, findings, driver_log_tail)

    if args.output:
        Path(args.output).write_text(report)
        print(f"Report written to: {args.output}")
    else:
        print(report)

    # Exit code
    if adbc_result and adbc_result[0]:
        sys.exit(0)
    else:
        sys.exit(1)


if __name__ == "__main__":
    main()
