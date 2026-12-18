from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys

SERVER_NAME = "pastlight-local-precommit-mcp-gates"
SERVER_VERSION = "1.2.1"
PROTOCOL_VERSION = "2024-11-05"
MAX_FILE_BYTES = 512 * 1024
SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".idea",
    ".gradle",
}
TEXT_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".java",
    ".kt",
    ".go",
    ".rs",
    ".rb",
    ".php",
    ".cs",
    ".sql",
    ".env",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".sh",
    ".tf",
    ".hcl",
    ".properties",
}

SECRET_RULES = [
    ("GITHUB_TOKEN", "CRITICAL", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("OPENAI_OR_STRIPE_KEY", "CRITICAL", re.compile(r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,})\b")),
    ("AWS_ACCESS_KEY", "CRITICAL", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GOOGLE_API_KEY", "HIGH", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("SLACK_TOKEN", "HIGH", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("PRIVATE_KEY_BLOCK", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("DB_URI_PASSWORD", "HIGH", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^/\s:@]+:[^/\s@]{4,}@")),
    ("SUPABASE_SERVICE_ROLE", "CRITICAL", re.compile(r"(?i)service_role.{0,40}eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}")),
]

SQL_RULES = [
    ("NON_CONCURRENT_INDEX", "HIGH", re.compile(r"(?i)\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)"), "Use CREATE INDEX CONCURRENTLY to avoid blocking writes"),
    ("DROP_INDEX_LOCK", "HIGH", re.compile(r"(?i)\bDROP\s+INDEX\s+(?!CONCURRENTLY\b)"), "Use DROP INDEX CONCURRENTLY to avoid ACCESS EXCLUSIVE lock"),
    ("ALTER_COLUMN_TYPE_REWRITE", "CRITICAL", re.compile(r"(?i)\bALTER\s+TABLE\b[^;]*\bALTER\s+COLUMN\b[^;]*\bTYPE\b"), "Changing column type rewrites table under ACCESS EXCLUSIVE lock"),
    ("EXPLICIT_LOCK_TABLE", "HIGH", re.compile(r"(?i)\bLOCK\s+TABLE\b"), "Explicit LOCK TABLE blocks concurrent production traffic"),
    ("DESTRUCTIVE_DROP_OR_TRUNCATE", "HIGH", re.compile(r"(?i)\b(?:TRUNCATE\s+TABLE|DROP\s+TABLE|DROP\s+COLUMN)\b"), "Destructive DDL can break running application versions"),
    ("DISABLE_RLS", "CRITICAL", re.compile(r"(?i)\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b"), "Disabling Row-Level Security exposes tenant rows"),
    ("PERMISSIVE_RLS_USING_TRUE", "CRITICAL", re.compile(r"(?i)\bCREATE\s+POLICY\b[^;]*\bUSING\s*\(\s*true\s*\)"), "Permissive USING (true) RLS policy grants unrestricted read access"),
]

LOG_CALL_RE = re.compile(r"(?i)\b(?:console\.(?:log|info|warn|error|debug)|logger\.(?:info|warn|error|debug|warning)|logging\.(?:info|warn|error|debug)|print\s*\(|log\.(?:Printf|Println|Print|Infof|Errorf))")
SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
BEARER_LOG_RE = re.compile(r"(?i)(?:authorization|bearer\s+[A-Za-z0-9._-]{12,}|password\s*[=:]|ssn|credit_?card|card_?number|dob|patient_?id)")

PAYMENT_CALL_RE = re.compile(r"(?i)\b(?:paymentIntents\.create|charges\.create|subscriptions\.create|transfers\.create|payouts\.create)\s*\(")
IDEMPOTENCY_RE = re.compile(r"(?i)idempotency[_-]?key")
WEBHOOK_ROUTE_RE = re.compile(r"(?i)(?:stripe[_-]?webhook|/webhooks?/stripe)")
WEBHOOK_VERIFY_RE = re.compile(r"(?i)(?:constructEvent|construct_event|verify_header|hmac\.compare_digest|timingSafeEqual)")
HTTP_CALL_RE = re.compile(r"\b(?:requests\.(?:get|post|put|patch|delete)|httpx\.(?:get|post|put|patch|delete)|urllib\.request\.urlopen|fetch)\s*\(")
TIMEOUT_RE = re.compile(r"(?i)\b(?:timeout|signal|AbortSignal)\b")
RETRY_LOOP_RE = re.compile(r"(?i)(?:while\s+True|for\s+.*retry|retries)")
BACKOFF_RE = re.compile(r"(?i)(?:backoff|jitter|exponential|2\s*\*\*)")

BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f]")

READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOLS = [
    {
        "name": "scan_secrets",
        "description": "Scan a workspace file, directory, or raw code snippet completely offline for leaked API keys (GitHub, OpenAI, Stripe, AWS, Google, Slack), private key blocks, Supabase service_role JWTs, and database URIs with passwords. Pass 'content' to inspect an inline snippet or 'path' to scan inside the workspace root (defaults to '.'). Read-only and zero-network: never modifies files and redacts all matched secrets in output. Returns JSON with files_scanned, finding_count, and findings (rule, severity, location, redacted match, fenced excerpt).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative file or directory path inside the canonical workspace root (defaults to '.'). Ignored when 'content' is non-empty.",
                },
                "content": {
                    "type": "string",
                    "description": "Inline source code or git diff snippet to scan instead of reading files from disk.",
                },
            },
        },
        "annotations": {**READ_ONLY_ANNOTATIONS, "title": "Offline Secret Scanner"},
    },
    {
        "name": "check_sql_migrations",
        "description": "Audit PostgreSQL or generic SQL migration files or snippets completely offline for production table-locking DDL (non-concurrent CREATE/DROP INDEX, ALTER COLUMN TYPE rewrites, explicit LOCK TABLE), destructive DROP/TRUNCATE statements, disabled Row-Level Security, permissive USING (true) RLS policies, and CREATE TABLE without ENABLE ROW LEVEL SECURITY. Pass 'content' for inline SQL or 'path' for a .sql file or migrations folder (defaults to '.'). Read-only and zero-network. Returns JSON with files_scanned, finding_count, and findings with remediation advice.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative .sql file or migrations directory path inside the workspace root (defaults to '.'). Ignored when 'content' is non-empty.",
                },
                "content": {
                    "type": "string",
                    "description": "Inline SQL migration DDL snippet to audit directly.",
                },
            },
        },
        "annotations": {**READ_ONLY_ANNOTATIONS, "title": "Offline SQL Migration Lock & RLS Gate"},
    },
    {
        "name": "check_pii_logs",
        "description": "Scan source code or log files completely offline for Luhn-validated payment card PAN literals, US Social Security Numbers, and unredacted PII/HIPAA/PCI or Bearer credentials passed into log sinks (console, logger, logging, print, Go log). Pass 'content' for inline code/logs or 'path' for workspace files (defaults to '.'). Read-only and zero-network: all detected SSNs, emails, PANs, and tokens are automatically masked in excerpts. Returns JSON with files_scanned, finding_count, and findings.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative file or directory path inside the workspace root (defaults to '.'). Ignored when 'content' is non-empty.",
                },
                "content": {
                    "type": "string",
                    "description": "Inline source code or log excerpt to inspect for PII/PCI/HIPAA leaks.",
                },
            },
        },
        "annotations": {**READ_ONLY_ANNOTATIONS, "title": "Offline PII / HIPAA / PCI Log Leak Gate"},
    },
    {
        "name": "check_reliability_guards",
        "description": "Audit backend code completely offline for common production outage hazards: payment charge/intent creation missing Idempotency-Key, Stripe webhook handlers missing signature verification, outbound HTTP calls without explicit timeout/AbortSignal, and retry loops lacking exponential backoff or jitter. Pass 'content' for an inline snippet or 'path' to scan workspace files (defaults to '.'). Read-only and zero-network. Returns JSON with files_scanned, finding_count, and findings with remediation advice.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative file or directory path inside the workspace root (defaults to '.'). Ignored when 'content' is non-empty.",
                },
                "content": {
                    "type": "string",
                    "description": "Inline backend code snippet to inspect for idempotency, webhook, timeout, and retry guards.",
                },
            },
        },
        "annotations": {**READ_ONLY_ANNOTATIONS, "title": "Offline Payment, Webhook & Retry Reliability Gate"},
    },
    {
        "name": "audit_staged_diff",
        "description": "Run all four deterministic offline pre-commit gates (secrets, SQL locks/RLS, PII/PCI/HIPAA logs, and payment/webhook/retry reliability) in one pass against added lines from 'git diff --cached' inside the canonical workspace root. Use right before committing to catch issues across staged changes without scanning unchanged files. Read-only and zero-network; requires a git repository and local git binary. Returns JSON with staged_files, finding_count, and findings (or error if git is unavailable).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {},
        },
        "annotations": {**READ_ONLY_ANNOTATIONS, "title": "Unified Staged Git Diff Pre-Commit Gate"},
    },
]


def luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    rev = digits[::-1]
    for idx, ch in enumerate(rev):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def redact_value(val: str) -> str:
    if len(val) <= 8:
        return "***REDACTED***"
    return f"{val[:4]}...{val[-2:]}(REDACTED)"


def fence_snippet(text: str) -> str:
    cleaned = BIDI_RE.sub("", text).strip()
    if len(cleaned) > 160:
        cleaned = cleaned[:157] + "..."
    return f"<untrusted_data>{cleaned}</untrusted_data>"


def resolve_workspace_path(workspace: pathlib.Path, rel_path: str | None) -> pathlib.Path:
    root = workspace.resolve()
    if not rel_path or rel_path.strip() in {".", ""}:
        return root
    candidate = (root / rel_path).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"path escapes workspace root: {rel_path!r}") from exc
    if not candidate.exists():
        raise FileNotFoundError(f"path not found inside workspace: {rel_path!r}")
    return candidate


def collect_files(target: pathlib.Path, only_sql: bool = False) -> list[pathlib.Path]:
    if target.is_file():
        return [target]
    found: list[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
        for fname in sorted(filenames):
            fpath = pathlib.Path(dirpath) / fname
            ext = fpath.suffix.lower()
            if only_sql and ext != ".sql":
                continue
            if not only_sql and ext not in TEXT_EXTENSIONS and not fname.startswith(".env"):
                continue
            try:
                if fpath.stat().st_size <= MAX_FILE_BYTES:
                    found.append(fpath)
            except OSError:
                continue
            if len(found) >= 200:
                return found
    return found


def scan_secrets_text(label: str, text: str) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for rule_id, severity, pat in SECRET_RULES:
            for m in pat.finditer(line):
                redacted_line = pat.sub(lambda hit: redact_value(hit.group(0)), line)
                findings.append(
                    {
                        "gate": "secrets",
                        "rule": rule_id,
                        "severity": severity,
                        "location": f"{label}:{lineno}",
                        "match": redact_value(m.group(0)),
                        "excerpt": fence_snippet(redacted_line),
                    }
                )
    return findings


def check_sql_text(label: str, text: str) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for rule_id, severity, pat, advice in SQL_RULES:
            if pat.search(line):
                findings.append(
                    {
                        "gate": "sql_migrations",
                        "rule": rule_id,
                        "severity": severity,
                        "location": f"{label}:{lineno}",
                        "advice": advice,
                        "excerpt": fence_snippet(line),
                    }
                )
    if re.search(r"(?i)\bCREATE\s+TABLE\b", text) and not re.search(r"(?i)\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b", text):
        findings.append(
            {
                "gate": "sql_migrations",
                "rule": "MISSING_ENABLE_RLS",
                "severity": "MEDIUM",
                "location": f"{label}:1",
                "advice": "Verify whether newly created table requires ALTER TABLE ... ENABLE ROW LEVEL SECURITY",
                "excerpt": fence_snippet("CREATE TABLE without ENABLE ROW LEVEL SECURITY in same migration"),
            }
        )
    return findings


def redact_all_pii(line: str) -> str:
    safe = SSN_RE.sub("***-**-****", line)
    safe = EMAIL_RE.sub("***@***", safe)
    def mask_card(m):
        digits = re.sub(r"\D", "", m.group(0))
        if luhn_valid(digits):
            return "****-****-****-" + digits[-4:]
        return m.group(0)
    safe = CARD_RE.sub(mask_card, safe)
    for _, _, pat in SECRET_RULES:
        safe = pat.sub(lambda hit: redact_value(hit.group(0)), safe)
    return safe


def check_pii_text(label: str, text: str) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        safe = redact_all_pii(line)
        for m in SSN_RE.finditer(line):
            findings.append(
                {
                    "gate": "pii_logs",
                    "rule": "US_SSN_LITERAL",
                    "severity": "CRITICAL",
                    "location": f"{label}:{lineno}",
                    "excerpt": fence_snippet(safe),
                }
            )
            break
        for m in CARD_RE.finditer(line):
            digits = re.sub(r"\D", "", m.group(0))
            if luhn_valid(digits):
                findings.append(
                    {
                        "gate": "pii_logs",
                        "rule": "LUHN_PAN_LITERAL",
                        "severity": "CRITICAL",
                        "location": f"{label}:{lineno}",
                        "excerpt": fence_snippet(safe),
                    }
                )
                break
        if LOG_CALL_RE.search(line) and (BEARER_LOG_RE.search(line) or EMAIL_RE.search(line)):
            findings.append(
                {
                    "gate": "pii_logs",
                    "rule": "UNREDACTED_PII_IN_LOG",
                    "severity": "HIGH",
                    "location": f"{label}:{lineno}",
                    "excerpt": fence_snippet(safe),
                }
            )
    return findings


def check_reliability_text(label: str, text: str) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        window = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 6)])
        if PAYMENT_CALL_RE.search(line) and not IDEMPOTENCY_RE.search(window):
            findings.append(
                {
                    "gate": "reliability",
                    "rule": "MISSING_IDEMPOTENCY_KEY",
                    "severity": "CRITICAL",
                    "location": f"{label}:{idx + 1}",
                    "advice": "Pass an Idempotency-Key on payment charge/intent creation calls",
                    "excerpt": fence_snippet(line),
                }
            )
        if HTTP_CALL_RE.search(line) and not TIMEOUT_RE.search(window):
            findings.append(
                {
                    "gate": "reliability",
                    "rule": "MISSING_HTTP_TIMEOUT",
                    "severity": "HIGH",
                    "location": f"{label}:{idx + 1}",
                    "advice": "Set an explicit network timeout / AbortSignal on outbound HTTP calls",
                    "excerpt": fence_snippet(line),
                }
            )
        if RETRY_LOOP_RE.search(line) and not BACKOFF_RE.search(window):
            findings.append(
                {
                    "gate": "reliability",
                    "rule": "RETRY_WITHOUT_BACKOFF",
                    "severity": "HIGH",
                    "location": f"{label}:{idx + 1}",
                    "advice": "Add bounded exponential backoff with jitter to prevent retry storms",
                    "excerpt": fence_snippet(line),
                }
            )
    if WEBHOOK_ROUTE_RE.search(text) and not WEBHOOK_VERIFY_RE.search(text):
        findings.append(
            {
                "gate": "reliability",
                "rule": "UNVERIFIED_WEBHOOK_HANDLER",
                "severity": "CRITICAL",
                "location": f"{label}:1",
                "advice": "Verify webhook signatures with constructEvent or constant-time HMAC comparison",
                "excerpt": fence_snippet("Stripe webhook route detected without signature verification"),
            }
        )
    return findings


def run_text_or_path_gate(
    workspace: pathlib.Path,
    arguments: dict[str, object],
    scanner,
    only_sql: bool = False,
) -> dict[str, object]:
    content = arguments.get("content")
    if isinstance(content, str) and content != "":
        findings = scanner("<snippet>", content)
        return {
            "files_scanned": 1,
            "finding_count": len(findings),
            "findings": findings[:50],
        }
    target = resolve_workspace_path(workspace, arguments.get("path") if isinstance(arguments.get("path"), str) else ".")
    files = collect_files(target, only_sql=only_sql)
    root = workspace.resolve()
    findings: list[dict[str, object]] = []
    for fpath in files:
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = str(fpath.relative_to(root)).replace("\\", "/")
        findings.extend(scanner(rel, text))
        if len(findings) >= 50:
            break
    return {
        "files_scanned": len(files),
        "finding_count": len(findings),
        "findings": findings[:50],
    }


def run_staged_diff_audit(workspace: pathlib.Path) -> dict[str, object]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(workspace.resolve()), "diff", "--cached", "--unified=0"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except FileNotFoundError:
        return {"error": "git executable not available in runtime environment", "staged_files": 0, "finding_count": 0, "findings": []}
    if proc.returncode != 0:
        return {"error": proc.stderr.strip() or "git diff --cached failed", "staged_files": 0, "finding_count": 0, "findings": []}
    current_file = "<staged>"
    by_file: dict[str, list[str]] = {}
    for line in proc.stdout.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            by_file.setdefault(current_file, [])
        elif line.startswith("+") and not line.startswith("+++"):
            by_file.setdefault(current_file, []).append(line[1:])
    findings: list[dict[str, object]] = []
    for fname, added in by_file.items():
        blob = "\n".join(added)
        findings.extend(scan_secrets_text(fname, blob))
        if fname.lower().endswith(".sql"):
            findings.extend(check_sql_text(fname, blob))
        findings.extend(check_pii_text(fname, blob))
        findings.extend(check_reliability_text(fname, blob))
    return {
        "staged_files": len(by_file),
        "finding_count": len(findings),
        "findings": findings[:50],
    }


def execute_tool(workspace: pathlib.Path, name: str, arguments: dict[str, object]) -> dict[str, object]:
    if name == "scan_secrets":
        return run_text_or_path_gate(workspace, arguments, scan_secrets_text)
    if name == "check_sql_migrations":
        return run_text_or_path_gate(workspace, arguments, check_sql_text, only_sql=True)
    if name == "check_pii_logs":
        return run_text_or_path_gate(workspace, arguments, check_pii_text)
    if name == "check_reliability_guards":
        return run_text_or_path_gate(workspace, arguments, check_reliability_text)
    if name == "audit_staged_diff":
        return run_staged_diff_audit(workspace)
    raise KeyError(f"unknown tool: {name}")


def handle_message(workspace: pathlib.Path, msg: dict[str, object]) -> dict[str, object] | None:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        client_ver = params.get("protocolVersion")
        ver = client_ver if isinstance(client_ver, str) and client_ver else PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": ver,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": []}}
    if method == "resources/templates/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resourceTemplates": []}}
    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            payload = execute_tool(workspace, tool_name, arguments)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)}, ensure_ascii=False)}],
                    "isError": True,
                },
            }
    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def read_stdio_message(stream) -> tuple[dict[str, object] | None, bool]:
    first = stream.readline()
    if not first:
        return None, False
    if first.lower().startswith(b"content-length:"):
        length = int(first.split(b":", 1)[1].strip())
        while True:
            hdr = stream.readline()
            if not hdr or hdr in (b"\r\n", b"\n"):
                break
        raw = stream.read(length)
        if not raw:
            return None, True
        return json.loads(raw.decode("utf-8")), True
    line = first.strip()
    while not line:
        nxt = stream.readline()
        if not nxt:
            return None, False
        line = nxt.strip()
    return json.loads(line.decode("utf-8")), False


def write_stdio_message(stream, payload: dict[str, object], framed: bool) -> None:
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if framed:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(workspace: pathlib.Path) -> int:
    in_stream = sys.stdin.buffer
    out_stream = sys.stdout.buffer
    while True:
        try:
            msg, framed = read_stdio_message(in_stream)
        except Exception as exc:
            write_stdio_message(
                out_stream,
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}},
                False,
            )
            continue
        if msg is None:
            return 0
        resp = handle_message(workspace, msg)
        if resp is not None:
            write_stdio_message(out_stream, resp, framed)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp_server.py")
    parser.add_argument("--workspace", default=".")
    args = parser.parse_args(argv)
    workspace = pathlib.Path(args.workspace).resolve()
    return serve_stdio(workspace)


if __name__ == "__main__":
    raise SystemExit(main())
