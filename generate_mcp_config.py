from __future__ import annotations

import argparse
import json
import os
import pathlib
import platform
import shutil
import sys
from typing import Any

GATES: list[dict[str, Any]] = [
    {
        "slug": "diffvise",
        "name": "DiffVise",
        "marketplace_id": "37455",
        "marketplace_url": "https://plugins.jetbrains.com/plugin/37455-diffvise--ai-patch-audit-supply-chain-gate--mcp",
        "jar_name": "diffvise-mcp.jar",
        "folder_hints": ["diffvise"],
        "role": "AI-generated diff, secret, RLS, hallucinated dependency & exception pre-commit gate",
        "tools": [
            "audit_git_diff",
            "audit_patch_snippet",
            "check_dependencies_diff",
            "freeze_audit_baseline",
            "get_policy_rules",
            "audit_workspace",
            "generate_remediation_capsule",
        ],
    },
    {
        "slug": "schemabrace",
        "name": "SchemaBrace",
        "marketplace_id": "37458",
        "marketplace_url": "https://plugins.jetbrains.com/plugin/37458",
        "jar_name": "schemabrace-mcp.jar",
        "folder_hints": ["schemabrace"],
        "role": "Zero-downtime SQL migration, table-lock (ACCESS EXCLUSIVE/SHARE), RLS & ORM N+1 gate",
        "tools": [
            "audit_migrations_diff",
            "audit_migration_snippet",
            "check_schema_lock_risk",
            "plan_zero_downtime_rewrite",
            "freeze_migration_baseline",
            "get_migration_policy",
            "audit_workspace_migrations",
        ],
    },
    {
        "slug": "burnvalve",
        "name": "BurnValve",
        "marketplace_id": "37459",
        "marketplace_url": "https://plugins.jetbrains.com/plugin/37459",
        "jar_name": "burnvalve-mcp.jar",
        "folder_hints": ["burnvalve"],
        "role": "Cloud FinOps, runaway AI/LLM token loop, Terraform/K8s/Serverless spend-leak gate",
        "tools": [
            "audit_spend_diff",
            "audit_spend_snippet",
            "estimate_patch_burn",
            "plan_cost_cap_fixes",
            "freeze_spend_baseline",
            "get_finops_policy",
            "audit_workspace_spend",
        ],
    },
    {
        "slug": "speccinch",
        "name": "SpecCinch",
        "marketplace_id": "37460",
        "marketplace_url": "https://plugins.jetbrains.com/plugin/37460",
        "jar_name": "speccinch-mcp.jar",
        "folder_hints": ["speccinch"],
        "role": "Multi-protocol OpenAPI 3, Protobuf/gRPC, GraphQL, AsyncAPI, Avro & TS DTO breaking-change gate",
        "tools": [
            "audit_contract_diff",
            "compare_contract_versions",
            "check_consumer_blast_radius",
            "plan_compat_migration",
            "freeze_contract_baseline",
            "get_contract_policy",
            "audit_workspace_contracts",
        ],
    },
    {
        "slug": "piiweir",
        "name": "PiiWeir",
        "marketplace_id": "37461",
        "marketplace_url": "https://plugins.jetbrains.com/plugin/37461-piiweir--pii-hipaa-pci-data-flow-leak-gate--mcp",
        "jar_name": "piiweir-mcp.jar",
        "folder_hints": ["piiweir"],
        "role": "Offline PII, GDPR, HIPAA, PCI-DSS v4.0 & SOC 2 logging, OTel & serialization leak gate",
        "tools": [
            "audit_pii_diff",
            "audit_pii_snippet",
            "get_compliance_matrix",
            "plan_redaction_fixes",
            "freeze_pii_baseline",
            "get_pii_policy",
            "audit_workspace_pii",
        ],
    },
    {
        "slug": "faultchoke",
        "name": "FaultChoke",
        "marketplace_id": "37470",
        "marketplace_url": "https://plugins.jetbrains.com/plugin/37470-faultchoke--idempotency-retry-storm--concurrency-gate--mcp",
        "jar_name": "faultchoke-mcp.jar",
        "folder_hints": ["faultchoke"],
        "role": "Offline payment idempotency, retry-storm, timeout, @Transactional & async-concurrency gate",
        "tools": [
            "audit_reliability_diff",
            "audit_reliability_snippet",
            "get_outage_matrix",
            "plan_resilience_fixes",
            "freeze_reliability_baseline",
            "get_reliability_policy",
            "audit_workspace_reliability",
        ],
    },
    {
        "slug": "logsieve",
        "name": "LogSieve",
        "marketplace_id": "37223",
        "marketplace_url": "https://plugins.jetbrains.com/plugin/37223-logsieve--large-log-error-triage--mcp",
        "jar_name": "logsieve-mcp.jar",
        "folder_hints": ["logsieve", "LogSieve"],
        "role": "Multi-GB crash log forensics, error cluster triage & stack-trace root-cause MCP",
        "tools": [
            "cluster_log_errors",
            "diff_log_errors",
            "list_log_files",
            "incident_briefing",
            "summarize_log_overview",
            "query_log_window",
            "trace_request_logs",
        ],
    },
    {
        "slug": "cyclecut",
        "name": "CycleCut",
        "marketplace_id": "37284",
        "marketplace_url": "https://plugins.jetbrains.com/plugin/37284-cyclecut--architecture-guard-cut-planner--mcp",
        "jar_name": "cyclecut-mcp.jar",
        "folder_hints": ["cyclecut"],
        "role": "JVM/Gradle/Maven package & module circular dependency detector & cut-plan MCP",
        "tools": [
            "repo_health_summary",
            "check_arch_diff",
            "plan_cycle_cut",
            "simulate_cut",
            "freeze_baseline",
            "get_allowed_boundaries",
        ],
    },
]

GATE_BY_SLUG = {g["slug"]: g for g in GATES}


def default_jetbrains_plugin_roots() -> list[pathlib.Path]:
    system = platform.system().lower()
    home = pathlib.Path.home()
    candidates: list[pathlib.Path] = []
    if system == "windows":
        appdata = os.environ.get("APPDATA")
        localappdata = os.environ.get("LOCALAPPDATA")
        if appdata:
            candidates.append(pathlib.Path(appdata) / "JetBrains")
        if localappdata:
            candidates.append(pathlib.Path(localappdata) / "JetBrains")
            candidates.append(pathlib.Path(localappdata) / "Programs")
    elif system == "darwin":
        candidates.append(home / "Library" / "Application Support" / "JetBrains")
    else:
        candidates.append(home / ".local" / "share" / "JetBrains")
        candidates.append(home / ".config" / "JetBrains")
    return [p for p in candidates if p.is_dir()]


def discover_java_executable(explicit_java: str | None = None) -> str:
    if explicit_java:
        return explicit_java
    java_home = os.environ.get("JAVA_HOME")
    is_win = platform.system().lower() == "windows"
    exe_name = "java.exe" if is_win else "java"
    if java_home:
        candidate = pathlib.Path(java_home) / "bin" / exe_name
        if candidate.is_file():
            return str(candidate)
    for root in default_jetbrains_plugin_roots():
        for jbr in sorted(root.glob(f"**/jbr/bin/{exe_name}"), reverse=True):
            if jbr.is_file():
                return str(jbr)
    found = shutil.which("java")
    return found if found else "java"


def discover_mcp_jars(plugins_dirs: list[pathlib.Path]) -> dict[str, str]:
    found: dict[str, str] = {}
    targets = {g["jar_name"].lower(): g["slug"] for g in GATES}
    for root in plugins_dirs:
        if not root.exists():
            continue
        if root.is_file() and root.name.lower() in targets:
            found.setdefault(targets[root.name.lower()], str(root.resolve()))
            continue
        for jar in sorted(root.rglob("*-mcp.jar"), reverse=True):
            slug = targets.get(jar.name.lower())
            if slug and slug not in found and jar.is_file():
                found[slug] = str(jar.resolve())
    return found


def build_server_entries(
    selected_slugs: list[str],
    discovered_jars: dict[str, str],
    java_exec: str,
    workspace_dir: str,
    include_missing: bool,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    servers: dict[str, dict[str, Any]] = {}
    missing: list[str] = []
    for slug in selected_slugs:
        gate = GATE_BY_SLUG[slug]
        jar_path = discovered_jars.get(slug)
        if not jar_path:
            missing.append(slug)
            if not include_missing:
                continue
            jar_path = f"<JETBRAINS_PLUGINS_DIR>/{gate['folder_hints'][0]}/mcp/{gate['jar_name']}"
        servers[slug] = {
            "command": java_exec,
            "args": ["-jar", jar_path, workspace_dir],
        }
    return servers, missing


def toml_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def render_codex_toml(servers: dict[str, dict[str, Any]]) -> str:
    blocks: list[str] = []
    for slug, cfg in servers.items():
        args_str = ", ".join(f'"{toml_escape(a)}"' for a in cfg["args"])
        blocks.append(
            f"[mcp_servers.{slug}]\n"
            f'command = "{toml_escape(cfg["command"])}"\n'
            f"args = [{args_str}]\n"
        )
    return "\n".join(blocks)


def render_client_payload(client: str, servers: dict[str, dict[str, Any]]) -> str:
    if client == "codex":
        return render_codex_toml(servers)
    return json.dumps({"mcpServers": servers}, indent=2) + "\n"


def merge_and_write(output_path: pathlib.Path, client: str, servers: dict[str, dict[str, Any]]) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if client == "codex":
        new_block = render_codex_toml(servers)
        if output_path.is_file():
            existing = output_path.read_text(encoding="utf-8")
            for slug in servers:
                header = f"[mcp_servers.{slug}]"
                if header in existing:
                    raise RuntimeError(f"Section {header} already exists in {output_path}; remove it before merging.")
            sep = "" if (not existing or existing.endswith("\n\n")) else ("\n" if existing.endswith("\n") else "\n\n")
            output_path.write_text(existing + sep + new_block, encoding="utf-8")
        else:
            output_path.write_text(new_block, encoding="utf-8")
        return

    merged: dict[str, Any] = {}
    if output_path.is_file():
        raw = output_path.read_text(encoding="utf-8").strip()
        if raw:
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise RuntimeError(f"Expected top-level JSON object in {output_path}")
            merged = parsed
    existing_servers = merged.get("mcpServers")
    if not isinstance(existing_servers, dict):
        existing_servers = {}
    existing_servers.update(servers)
    merged["mcpServers"] = existing_servers
    output_path.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="generate_mcp_config.py")
    parser.add_argument(
        "--client",
        choices=["claude-code", "cursor", "codex", "windsurf", "junie"],
        default="claude-code",
    )
    parser.add_argument("--gates", default="all")
    parser.add_argument("--workspace", default=".")
    parser.add_argument("--plugins-dir", action="append", default=[])
    parser.add_argument("--java", default=None)
    parser.add_argument("--include-missing", action="store_true")
    parser.add_argument("--write", default=None)
    parser.add_argument("--list", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    if args.list:
        print(json.dumps({"gates": GATES}, indent=2))
        return 0

    if args.gates.strip().lower() == "all":
        selected = [g["slug"] for g in GATES]
    else:
        selected = []
        for token in args.gates.split(","):
            slug = token.strip().lower()
            if not slug:
                continue
            if slug not in GATE_BY_SLUG:
                print(f"error: unknown gate '{slug}' (valid: {', '.join(GATE_BY_SLUG)})", file=sys.stderr)
                return 2
            if slug not in selected:
                selected.append(slug)

    search_roots = [pathlib.Path(p) for p in args.plugins_dir] if args.plugins_dir else default_jetbrains_plugin_roots()
    discovered = discover_mcp_jars(search_roots)
    java_exec = discover_java_executable(args.java)
    workspace_str = str(pathlib.Path(args.workspace).resolve()) if args.workspace != "." else "."

    include_missing = args.include_missing or not discovered
    servers, missing = build_server_entries(selected, discovered, java_exec, workspace_str, include_missing)

    if args.write:
        merge_and_write(pathlib.Path(args.write), args.client, servers)
        print(
            json.dumps(
                {
                    "ok": True,
                    "client": args.client,
                    "written": str(pathlib.Path(args.write).resolve()),
                    "configured": list(servers.keys()),
                    "detected_local": sorted(discovered.keys()),
                    "missing_local": missing,
                }
            )
        )
        return 0

    sys.stdout.write(render_client_payload(args.client, servers))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
