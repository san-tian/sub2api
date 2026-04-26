import json
import os
import secrets
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import base64
from http.server import BaseHTTPRequestHandler, HTTPServer


REMOTE_URL = os.environ.get(
    "FEISHU_REMOTE_USERINFO_URL",
    "https://open.feishu.cn/open-apis/authen/v1/user_info",
)
PROXY_HOST = os.environ.get("PROXY_HOST", "127.0.0.1")
PROXY_PORT = int(os.environ.get("PROXY_PORT", "18080"))
PROVISION_ENABLED = os.environ.get("SUB2API_PROVISION_ENABLED", "false").lower() == "true"
PROVISION_NETWORK = os.environ.get("SUB2API_PROVISION_NETWORK", "sub2api-volc_sub2api-network")
PROVISION_PSQL_IMAGE = os.environ.get("SUB2API_PROVISION_PSQL_IMAGE", "postgres:18-alpine")
SUB2API_DB_HOST = os.environ.get("SUB2API_DATABASE_HOST", "172.28.0.2")
SUB2API_DB_PORT = os.environ.get("SUB2API_DATABASE_PORT", "5432")
SUB2API_DB_USER = os.environ.get("SUB2API_DATABASE_USER", "sub2api")
SUB2API_DB_PASSWORD = os.environ.get("SUB2API_DATABASE_PASSWORD", "")
SUB2API_DB_NAME = os.environ.get("SUB2API_DATABASE_DBNAME", "sub2api")
SUB2API_OIDC_ISSUER = os.environ.get("SUB2API_OIDC_ISSUER") or os.environ.get("DEX_ISSUER", "")
ALLOWED_EMAIL_DOMAINS = {
    value.strip().lower()
    for value in os.environ.get("FEISHU_ALLOWED_EMAIL_DOMAINS", "").split(",")
    if value.strip()
}
DEFAULT_API_KEY_TEMPLATES = os.environ.get(
    "SUB2API_DEFAULT_API_KEY_TEMPLATES",
    "anthropic:anthropic-中转站,anthropic-copilot:anthropic-copilot,openai-copilot:openai-copilot,openai:openai-中转站",
)
SUB2API_DEFAULT_USER_BALANCE = os.environ.get("SUB2API_DEFAULT_USER_BALANCE", "100000000")
SUB2API_DEFAULT_USER_CONCURRENCY = os.environ.get("SUB2API_DEFAULT_USER_CONCURRENCY", "50")


def log(message):
    print(message, file=sys.stderr, flush=True)


def json_response(handler, code, payload):
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(encoded)))
    handler.end_headers()
    handler.wfile.write(encoded)


def default_api_key_templates():
    templates = []
    for item in DEFAULT_API_KEY_TEMPLATES.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" not in item:
            raise RuntimeError(f"invalid SUB2API_DEFAULT_API_KEY_TEMPLATES item: {item}")
        key_name, group_name = item.split(":", 1)
        key_name = key_name.strip()
        group_name = group_name.strip()
        if not key_name or not group_name:
            raise RuntimeError(f"invalid SUB2API_DEFAULT_API_KEY_TEMPLATES item: {item}")
        templates.append({
            "key_name": key_name[:100],
            "group_name": group_name[:100],
            "api_key": "sk-" + secrets.token_hex(32),
        })
    return templates


SYNTHETIC_EMAIL_DOMAIN = os.environ.get("FEISHU_SYNTHETIC_EMAIL_DOMAIN", "feishu.local")


def feishu_login_email(data):
    email = (data.get("enterprise_email") or "").strip().lower()
    if not email:
        email = (data.get("email") or "").strip().lower()
    if ALLOWED_EMAIL_DOMAINS:
        if not email:
            return None, "missing email for domain allowlist"
        domain = email.rsplit("@", 1)[-1]
        if domain not in ALLOWED_EMAIL_DOMAINS:
            return None, "email domain is not allowed"
    if not email:
        open_id = (data.get("open_id") or "").strip().lower()
        if not open_id:
            return None, "missing feishu open_id"
        email = f"{open_id}@{SYNTHETIC_EMAIL_DOMAIN}"
    return email, ""


def provision_sub2api_user(flattened):
    if not PROVISION_ENABLED:
        return
    if not SUB2API_DB_PASSWORD:
        raise RuntimeError("SUB2API_DATABASE_PASSWORD is required when provisioning is enabled")
    if not SUB2API_OIDC_ISSUER:
        raise RuntimeError("SUB2API_OIDC_ISSUER or DEX_ISSUER is required when provisioning is enabled")

    email = flattened["enterprise_email"].strip().lower()
    subject = flattened["open_id"].strip()
    provider_subjects = [subject]
    dex_subject = dex_oauth_connector_subject("feishu", subject)
    if dex_subject and dex_subject != subject:
        provider_subjects.append(dex_subject)
    username = (flattened.get("name") or email.split("@", 1)[0])[:100]
    disabled_password_hash = "oidc-only:" + secrets.token_hex(24)
    metadata = json.dumps(
        {
            "source": "dex-feishu-userinfo-proxy",
            "email": email,
            "name": flattened.get("name", ""),
            "union_id": flattened.get("union_id", ""),
            "avatar_url": flattened.get("avatar_url", ""),
        },
        ensure_ascii=False,
    )
    api_key_templates = default_api_key_templates()
    api_key_templates_json = json.dumps(api_key_templates, ensure_ascii=False)

    sql = r"""
BEGIN;
WITH selected_user AS (
    SELECT id FROM users
    WHERE lower(email) = lower(:'email') AND deleted_at IS NULL
    ORDER BY id ASC
    LIMIT 1
), inserted_user AS (
    INSERT INTO users (
        email, password_hash, role, balance, concurrency, status,
        username, notes, signup_source, rpm_limit,
        created_at, updated_at
    )
    SELECT :'email', :'password_hash', 'user', :'initial_balance'::numeric, :'initial_concurrency'::int, 'active', :'username', '', 'oidc', 0, now(), now()
    WHERE NOT EXISTS (SELECT 1 FROM selected_user)
    RETURNING id
), effective_user AS (
    SELECT id FROM selected_user
    UNION ALL
    SELECT id FROM inserted_user
), updated_user AS (
    UPDATE users
    SET balance = :'initial_balance'::numeric,
        concurrency = :'initial_concurrency'::int,
        updated_at = now()
    WHERE id = (SELECT id FROM effective_user LIMIT 1)
    RETURNING id
), input_subjects AS (
    SELECT DISTINCT unnest(string_to_array(:'provider_subjects', E'\n')) AS provider_subject
), conflicting_identity AS (
    SELECT ai.user_id
    FROM auth_identities ai
    JOIN input_subjects s ON s.provider_subject = ai.provider_subject
    WHERE ai.provider_type = 'oidc'
      AND ai.provider_key = :'issuer'
      AND ai.user_id <> (SELECT id FROM effective_user LIMIT 1)
    LIMIT 1
), inserted_identity AS (
    INSERT INTO auth_identities (
        user_id, provider_type, provider_key, provider_subject,
        verified_at, issuer, metadata, created_at, updated_at
    )
    SELECT (SELECT id FROM effective_user LIMIT 1), 'oidc', :'issuer', s.provider_subject, now(), :'issuer', :'metadata'::jsonb, now(), now()
    FROM input_subjects s
    WHERE NOT EXISTS (SELECT 1 FROM conflicting_identity)
    ON CONFLICT (provider_type, provider_key, provider_subject) DO UPDATE
      SET updated_at = now(),
          verified_at = COALESCE(auth_identities.verified_at, EXCLUDED.verified_at),
          issuer = COALESCE(auth_identities.issuer, EXCLUDED.issuer),
          metadata = auth_identities.metadata || EXCLUDED.metadata
      WHERE auth_identities.user_id = EXCLUDED.user_id
    RETURNING id
), requested_api_keys AS (
    SELECT
        value->>'key_name' AS key_name,
        value->>'group_name' AS group_name,
        value->>'api_key' AS api_key
    FROM jsonb_array_elements(:'api_key_templates'::jsonb) AS value
), resolved_api_keys AS (
    SELECT r.key_name, r.group_name, r.api_key, g.id AS group_id
    FROM requested_api_keys r
    JOIN groups g ON g.name = r.group_name
    WHERE g.deleted_at IS NULL AND g.status = 'active'
), missing_api_key_groups AS (
    SELECT r.group_name
    FROM requested_api_keys r
    LEFT JOIN resolved_api_keys resolved ON resolved.key_name = r.key_name AND resolved.group_name = r.group_name
    WHERE resolved.group_id IS NULL
), inserted_api_keys AS (
    INSERT INTO api_keys (
        user_id, key, name, group_id, status, quota, quota_used,
        rate_limit_5h, rate_limit_1d, rate_limit_7d,
        usage_5h, usage_1d, usage_7d, created_at, updated_at
    )
    SELECT
        (SELECT id FROM effective_user LIMIT 1), r.api_key, r.key_name, r.group_id, 'active', 0, 0,
        0, 0, 0,
        0, 0, 0, now(), now()
    FROM resolved_api_keys r
    WHERE NOT EXISTS (SELECT 1 FROM conflicting_identity)
      AND NOT EXISTS (
        SELECT 1
        FROM api_keys ak
        WHERE ak.user_id = (SELECT id FROM effective_user LIMIT 1)
          AND ak.group_id = r.group_id
          AND ak.deleted_at IS NULL
      )
    RETURNING id
)
SELECT
    (SELECT id FROM effective_user LIMIT 1) AS user_id,
    (SELECT count(*) FROM conflicting_identity) AS conflict_count,
    (SELECT count(*) FROM inserted_identity) AS identity_ok,
    (SELECT count(*) FROM missing_api_key_groups) AS missing_group_count,
    COALESCE((SELECT string_agg(group_name, ',') FROM missing_api_key_groups), '') AS missing_groups,
    (SELECT count(*) FROM inserted_api_keys) AS api_keys_created;
COMMIT;
"""

    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir="/tmp", prefix="sub2api_provision_", suffix=".sql", delete=False) as script:
        script.write(sql)
        script_path = script.name
    os.chmod(script_path, 0o644)
    output_path = f"{script_path}.out"
    error_path = f"{script_path}.err"

    try:
        script_name = os.path.basename(script_path)
        output_name = os.path.basename(output_path)
        error_name = os.path.basename(error_path)
        psql_args = [
            "psql",
            "-h",
            SUB2API_DB_HOST,
            "-p",
            SUB2API_DB_PORT,
            "-U",
            SUB2API_DB_USER,
            "-d",
            SUB2API_DB_NAME,
            "-v",
            "ON_ERROR_STOP=1",
            "-v",
            f"email={email}",
            "-v",
            f"password_hash={disabled_password_hash}",
            "-v",
            f"username={username}",
            "-v",
            f"initial_balance={SUB2API_DEFAULT_USER_BALANCE}",
            "-v",
            f"initial_concurrency={SUB2API_DEFAULT_USER_CONCURRENCY}",
            "-v",
            f"issuer={SUB2API_OIDC_ISSUER}",
            "-v",
            f"provider_subjects={'\n'.join(provider_subjects)}",
            "-v",
            f"metadata={metadata}",
            "-v",
            f"api_key_templates={api_key_templates_json}",
            "-At",
            "-P",
            "pager=off",
            "-o",
            f"/hosttmp/{output_name}",
            "-f",
            f"/hosttmp/{script_name}",
        ]
        cmd = [
            "docker",
            "run",
            "--rm",
            "--network",
            PROVISION_NETWORK,
            "-e",
            "PGPASSWORD",
            "-v",
            "/tmp:/hosttmp",
            PROVISION_PSQL_IMAGE,
            "sh",
            "-lc",
            "exec \"$@\" 2>/hosttmp/" + error_name,
            "sh",
            *psql_args,
        ]
        env = os.environ.copy()
        env["PGPASSWORD"] = SUB2API_DB_PASSWORD
        env.setdefault("DOCKER_API_VERSION", "1.43")
        result = subprocess.run(cmd, env=env, text=True, capture_output=True, timeout=30)
        psql_error = ""
        if os.path.exists(error_path):
            with open(error_path, "r", encoding="utf-8", errors="replace") as error_file:
                psql_error = error_file.read().strip()
        if result.returncode != 0:
            raise RuntimeError(psql_error or result.stderr.strip() or "psql provisioning failed")
        with open(output_path, "r", encoding="utf-8") as output_file:
            psql_output = output_file.read()
        summary_line = next((line for line in psql_output.splitlines() if "|" in line), "")
        parts = summary_line.split("|") if summary_line else []
        if len(parts) >= 2 and parts[1] == "1":
            raise RuntimeError("oidc identity already belongs to another sub2api user")
        if len(parts) >= 4 and parts[3] != "0":
            missing_groups = parts[4] if len(parts) >= 5 else ""
            raise RuntimeError(f"default api key group not found: {missing_groups}")
        created_keys = parts[5] if len(parts) >= 6 else "0"
        log(f"[provision] ensured sub2api user/binding/default_keys email={email} subject={subject} created_keys={created_keys}")
    finally:
        for path in (script_path, output_path, error_path):
            try:
                os.unlink(path)
            except OSError:
                pass


def dex_oauth_connector_subject(connector_id, user_id):
    connector_id = (connector_id or "").strip()
    user_id = (user_id or "").strip()
    if not connector_id or not user_id:
        return ""
    if len(connector_id) > 127 or len(user_id) > 127:
        return ""
    raw = bytes([0x0A, len(user_id)]) + user_id.encode("utf-8") + bytes([0x12, len(connector_id)]) + connector_id.encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/userinfo":
            self.send_response(404)
            self.end_headers()
            return

        auth = self.headers.get("Authorization", "")
        if not auth:
            self.send_response(401)
            self.end_headers()
            return

        req = urllib.request.Request(
            REMOTE_URL,
            headers={"Authorization": auth},
            method="GET",
        )

        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = resp.read()
                payload = json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read()
            self.send_response(exc.code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return

        data = payload.get("data") or {}
        login_email, deny_reason = feishu_login_email(data)
        if deny_reason:
            log(f"[authz] rejected feishu user: {deny_reason}")
            json_response(self, 403, {"error": "forbidden", "error_description": deny_reason})
            return

        flattened = {
            "open_id": data.get("open_id", ""),
            "name": data.get("name", ""),
            "enterprise_email": login_email,
            "email_verified": True,
            "union_id": data.get("union_id", ""),
            "avatar_url": data.get("avatar_url", ""),
        }
        if not flattened["open_id"]:
            json_response(self, 403, {"error": "forbidden", "error_description": "missing feishu open_id"})
            return

        try:
            provision_sub2api_user(flattened)
        except Exception as exc:
            log(f"[provision] failed: {exc}")
            json_response(self, 500, {"error": "provision_failed", "error_description": "failed to provision sub2api user"})
            return

        encoded = json.dumps(flattened).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    HTTPServer((PROXY_HOST, PROXY_PORT), Handler).serve_forever()
