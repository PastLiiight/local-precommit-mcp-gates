# Local Pre-Commit MCP Gates (Zero-Port Offline Suite for JetBrains & AI Coding Agents)

[![CI](https://github.com/PastLiiight/local-precommit-mcp-gates/actions/workflows/ci.yml/badge.svg)](https://github.com/PastLiiight/local-precommit-mcp-gates/actions/workflows/ci.yml)
[![Official MCP Registry: Active](https://img.shields.io/badge/Official_MCP_Registry-Active-123C70.svg)](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.PastLiiight%2Flocal-precommit-mcp-gates/versions/latest)
[![PastLiiight/local-precommit-mcp-gates MCP server](https://glama.ai/mcp/servers/PastLiiight/local-precommit-mcp-gates/badges/score.svg)](https://glama.ai/mcp/servers/PastLiiight/local-precommit-mcp-gates)
[![JetBrains Marketplace: 8-Plugin Suite](https://img.shields.io/badge/JetBrains_Marketplace-8_Plugins_%C2%B7_55_MCP_Tools-123C70.svg)](https://plugins.jetbrains.com/vendor/past-light)
[![Free GitHub Actions: 6 Live](https://img.shields.io/badge/GitHub_Actions-6_Free_CI_Gates-181818.svg)](#complementary-free-github-actions-ci-gates)
[![License: MIT](https://img.shields.io/badge/License-MIT-181818.svg)](LICENSE)
[![Transport: Zero-Port Stdio](https://img.shields.io/badge/MCP_Transport-Zero--Port_Stdio-123C70.svg)](#why-zero-port-local-jvm-gates)
[![Privacy: 100% Offline](https://img.shields.io/badge/Privacy-100%25_Offline-C72043.svg)](#why-zero-port-local-jvm-gates)

Deterministic, **100% offline, zero-port `stdio` Model Context Protocol (MCP) pre-commit gates** by [Past Light](https://pastlight.dev) — combining a **standalone MIT zero-dependency Python `stdio` MCP server** ([`mcp_server.py`](mcp_server.py) + hardened non-root [`Dockerfile`](Dockerfile), 5 instant pre-commit tools with zero IDE prerequisite), **all 8/8 publicly live JetBrains Marketplace local JVM MCP plugins (55 deep AST/bytecode tools, including FaultChoke v1.0.0 `#37470`)** via [`generate_mcp_config.py`](generate_mcp_config.py), and **6/6 free GitHub Marketplace CI Actions**.

Connect **Claude Code**, **Cursor**, **OpenAI Codex CLI**, **Windsurf**, and **JetBrains AI / Junie** directly to offline pre-commit analyzers—catching leaked secrets, table-locking SQL migrations & RLS flaws, unredacted PII/HIPAA/PCI log leaks, payment idempotency/webhook/retry-storm traps, runaway LLM/cloud spend, breaking API contracts, crash log root causes, and dependency cycles **before code ever hits Git**, with **zero cloud uploads, zero API keys, and zero open localhost TCP ports**.

> **Securing your own MCP servers in CI?** See our companion single-binary Rust CLI **[PastLiiight/driftchock](https://github.com/PastLiiight/driftchock)** ([v0.1.0 binaries](https://github.com/PastLiiight/driftchock/releases/tag/v0.1.0)) — BYOK cryptographic SHA-256 tool pinning, silent rug-pull & invisible Unicode smuggling detection (SARIF 2.1.0), and `2026-07-28` stateless Streamable-HTTP regression probes.

---

## Option A: 5-Second Standalone MIT Python MCP Server (Zero IDE Required)

Run [`mcp_server.py`](mcp_server.py) directly with Python 3.9+ stdlib only (zero `pip install`, zero external binaries, zero open TCP ports):

```json
{
  "mcpServers": {
    "pastlight-precommit-gates": {
      "command": "python",
      "args": ["/path/to/local-precommit-mcp-gates/mcp_server.py", "--workspace", "."]
    }
  }
}
```

| Built-In MIT MCP Tool | What It Checks Offline (<20 ms) |
| :--- | :--- |
| `scan_secrets` | Leaked GitHub/OpenAI/Stripe/AWS/Google/Slack tokens, private keys, Supabase `service_role` JWTs, DB URIs with passwords (auto-redacted + `<untrusted_data>` fenced) |
| `check_sql_migrations` | Non-concurrent `CREATE`/`DROP INDEX`, `ALTER COLUMN TYPE` table rewrites, `LOCK TABLE`, destructive drops, `DISABLE ROW LEVEL SECURITY`, permissive `USING (true)` RLS |
| `check_pii_logs` | Luhn-validated payment PANs, US SSNs, and unredacted PII/Bearer tokens written to log sinks (auto-redacted) |
| `check_reliability_guards` | Payment charge calls missing `Idempotency-Key`, unverified Stripe webhooks, untimed HTTP calls, backoff-free retry loops |
| `audit_staged_diff` | Runs all 4 deterministic gates above against `git diff --cached` inside the canonical workspace root |

### Docker Quickstart (Non-Root, Zero-Dependency, Glama Inspection Ready)

Build and run the minimal non-root `python:3.12-slim-bookworm` container (`USER mcp`, `PYTHONUNBUFFERED=1`, zero open TCP ports, zero external pip packages):

```bash
docker build -t pastlight-precommit-mcp-gates .
docker run -i --rm -v "$(pwd):/workspace:ro" pastlight-precommit-mcp-gates --workspace /workspace
```

MCP client configuration using Docker `stdio`:

```json
{
  "mcpServers": {
    "pastlight-precommit-gates": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-v", "/path/to/repo:/workspace:ro",
        "pastlight-precommit-mcp-gates",
        "--workspace", "/workspace"
      ]
    }
  }
}
```

---

## Option B: Deep IDE & JVM MCP Plugin Suite (All 8/8 Live on JetBrains Marketplace · 55 Local MCP Tools)

Every live plugin targets IntelliJ Platform 2025.1+ (including free IntelliJ IDEA Community & PyCharm Community editions via `com.intellij.modules.platform`, plus CycleCut for JVM/Community/Ultimate) and ships a self-contained zero-port `*-mcp.jar` (`Java 17+` / bundled JetBrains Runtime).

| Plugin | JetBrains Marketplace | 60fps Demo | Zero-Port MCP Server | What It Blocks / Solves Offline | Core MCP Tools (55 Total) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **DiffVise** | [#37455](https://plugins.jetbrains.com/plugin/37455-diffvise--ai-patch-audit-supply-chain-gate--mcp) | [YouTube](https://www.youtube.com/watch?v=TDcwnxmPoK0) | `diffvise-mcp.jar` | AI-generated code diffs: leaked secrets/JWTs, permissive SQL/RLS, swallowed errors, hallucinated/typosquatted packages | 7 tools: `audit_git_diff`, `audit_patch_snippet`, `check_dependencies_diff`, `freeze_audit_baseline`, `get_policy_rules`, `audit_workspace`, `generate_remediation_capsule` |
| **SchemaBrace** | [#37458](https://plugins.jetbrains.com/plugin/37458-schemabrace--zero-downtime-migration-lock-gate--mcp) | [YouTube](https://www.youtube.com/watch?v=T1i6P1KLN_Y) | `schemabrace-mcp.jar` | Production-locking DDL (`ACCESS EXCLUSIVE`/`SHARE`), missing `CONCURRENTLY`, destructive drops, missing Postgres RLS, ORM N+1 | 7 tools: `audit_migrations_diff`, `audit_migration_snippet`, `check_schema_lock_risk`, `plan_zero_downtime_rewrite`, `freeze_migration_baseline`, `get_migration_policy`, `audit_workspace_migrations` |
| **BurnValve** | [#37459](https://plugins.jetbrains.com/plugin/37459-burnvalve--cloud-finops-ai-spend-gate--mcp) | [YouTube](https://www.youtube.com/watch?v=sY5_yhCiVlw) | `burnvalve-mcp.jar` | Runaway OpenAI/Anthropic/Gemini loops missing `max_tokens`/timeouts, legacy models, Terraform/K8s/Serverless cost bombs & monthly USD budget caps | 7 tools: `audit_spend_diff`, `audit_spend_snippet`, `estimate_patch_burn`, `plan_cost_cap_fixes`, `freeze_spend_baseline`, `get_finops_policy`, `audit_workspace_spend` |
| **SpecCinch** | [#37460](https://plugins.jetbrains.com/plugin/37460-speccinch--api-contract-breaking-change-gate--mcp) | [YouTube](https://www.youtube.com/watch?v=idO6ujGVofo) | `speccinch-mcp.jar` | True Git `HEAD`-vs-staged structural breaking changes across OpenAPI 3, Protobuf/gRPC, GraphQL, AsyncAPI, JSON Schema/Avro & TypeScript DTOs | 7 tools: `audit_contract_diff`, `compare_contract_versions`, `check_consumer_blast_radius`, `plan_compat_migration`, `freeze_contract_baseline`, `get_contract_policy`, `audit_workspace_contracts` |
| **PiiWeir** | [#37461](https://plugins.jetbrains.com/plugin/37461-piiweir--pii-hipaa-pci-data-flow-leak-gate--mcp) | [YouTube](https://www.youtube.com/watch?v=LLgh7fGPyW8) | `piiweir-mcp.jar` | Unredacted PII/HIPAA/PCI-DSS/SOC 2 leaks into logs, OpenTelemetry/Sentry spans, `toString()`/`@JsonIgnore`, URL queries, CSV exports & Luhn-validated PAN literals | 7 tools: `audit_pii_diff`, `audit_pii_snippet`, `get_compliance_matrix`, `plan_redaction_fixes`, `freeze_pii_baseline`, `get_pii_policy`, `audit_workspace_pii` |
| **FaultChoke** | [#37470](https://plugins.jetbrains.com/plugin/37470-faultchoke--idempotency-retry-storm--concurrency-gate--mcp) | [YouTube](https://youtu.be/SNnoxRFWKQo) | `faultchoke-mcp.jar` | 3 AM production outages: payment charges missing `Idempotency-Key`, fixed-interval retry storms, missing HTTP/DB timeouts, `@Transactional` external I/O & AOP self-invocation, Python/Node async blocking & Go goroutine/socket leaks | 7 tools: `audit_reliability_diff`, `audit_reliability_snippet`, `get_outage_matrix`, `plan_resilience_fixes`, `freeze_reliability_baseline`, `get_reliability_policy`, `audit_workspace_reliability` |
| **LogSieve** | [#37223](https://plugins.jetbrains.com/plugin/37223-logsieve--large-log-error-triage--mcp) | [YouTube](https://www.youtube.com/watch?v=ejzqolD0RlU) | `logsieve-mcp.jar` | Multi-GB crash log forensics, error cluster triage, stack-trace extraction without blowing LLM context windows | 7 tools: `cluster_log_errors`, `diff_log_errors`, `list_log_files`, `incident_briefing`, `summarize_log_overview`, `query_log_window`, `trace_request_logs` |
| **CycleCut** | [#37284](https://plugins.jetbrains.com/plugin/37284-cyclecut--architecture-guard-cut-planner--mcp) | [YouTube](https://www.youtube.com/watch?v=YXmmsEuvfoM) | `cyclecut-mcp.jar` | Package & module circular dependency detection and minimal feedback-arc cut plans for JVM/Gradle/Maven projects | 6 tools: `repo_health_summary`, `check_arch_diff`, `plan_cycle_cut`, `simulate_cut`, `freeze_baseline`, `get_allowed_boundaries` |

> **Freemium Licensing**: Core pre-commit gates, baseline debt freezing, Top-5 findings, and local zero-port MCP connectivity are **Free Forever**. Pro tiers (`$29/yr` Individual · `$79/yr` Organization · **30-day free trial via JetBrains Marketplace**) unlock unlimited findings, full workspace scans, SARIF 2.1.0 & standalone HTML compliance reports, and batch remediation plans via RSA-verified local licensing.

---

## 30-Second Quickstart

### 1. Install the plugins you want from JetBrains Marketplace

Search **DiffVise**, **SchemaBrace**, **BurnValve**, **SpecCinch**, **PiiWeir**, **FaultChoke**, **LogSieve**, or **CycleCut** inside `Settings → Plugins → Marketplace` (dynamic plugins — no IDE restart required).

### 2. Auto-generate exact client config with `generate_mcp_config.py`

Zero external dependencies (Python 3.9+ stdlib only). Automatically discovers installed JetBrains plugin directories and bundled JetBrains Runtime (`jbr`) across **Windows, macOS, and Linux**:

```bash
# Claude Code (.mcp.json in current repo)
python generate_mcp_config.py --client claude-code --workspace . --write .mcp.json

# Cursor (.cursor/mcp.json)
python generate_mcp_config.py --client cursor --workspace . --write .cursor/mcp.json

# OpenAI Codex CLI (~/.codex/config.toml snippet)
python generate_mcp_config.py --client codex --workspace .

# Windsurf
python generate_mcp_config.py --client windsurf --workspace .

# JetBrains AI / Junie (.junie/mcp/mcp.json)
python generate_mcp_config.py --client junie --workspace . --write .junie/mcp/mcp.json

# Select specific gates only
python generate_mcp_config.py --client claude-code --gates diffvise,schemabrace,faultchoke --workspace .
```

Ready-to-copy static templates are also available under [`configs/`](configs/):
- [`configs/claude-code.mcp.json`](configs/claude-code.mcp.json)
- [`configs/cursor.mcp.json`](configs/cursor.mcp.json)
- [`configs/codex.config.toml`](configs/codex.config.toml)
- [`configs/windsurf.mcp_config.json`](configs/windsurf.mcp_config.json)
- [`configs/junie.mcp.json`](configs/junie.mcp.json)

---

## Why Zero-Port Local JVM Gates?

| Dimension | Cloud Code-Review SaaS | Localhost HTTP MCP Daemon | Past Light Zero-Port Stdio JVM Gates |
| :--- | :--- | :--- | :--- |
| **Source code leaves laptop?** | Yes (uploaded to 3rd-party API) | Sometimes / telemetry | **Never (100% offline JVM)** |
| **Open localhost TCP port?** | N/A | Yes (`127.0.0.1:xxxx` CSRF/DNS-rebinding risk) | **Zero open ports (pure `stdin`/`stdout`)** |
| **Median pre-commit audit latency** | 8–45 seconds (PR webhook round-trip) | 200–1,500 ms | **15–60 ms (local JVM + Git diff)** |
| **Prompt-injection protection** | Varies | Often raw text | **`<untrusted_data>` fencing + bidi stripping** |
| **Secret / PAN self-redaction** | Often echoed in PR comments | Varies | **Automatic Luhn PAN / SSN / JWT / token redaction** |
| **Works in HIPAA / PCI / Air-Gapped repos?** | Requires BAA / DPA / firewall exceptions | Blocked by strict port policies | **Yes, out of the box** |

---

## Real Before / After Cases

See [`examples/README.md`](examples/README.md) for 7 complete sanitized before/after interceptions covering:
1. Secret leaks, permissive Postgres RLS, swallowed errors & hallucinated packages (**DiffVise**)
2. Non-concurrent index locks & `ALTER COLUMN TYPE` rewrites (**SchemaBrace**)
3. Unbounded LLM loops & `+$23,700/mo` Terraform/Lambda cost bombs (**BurnValve**)
4. Breaking OpenAPI 3, Protobuf tag shifts & GraphQL non-null args (**SpecCinch**)
5. Unredacted payment PANs, SSNs & PHI flowing into logs & OTel spans (**PiiWeir**)
6. Missing payment `Idempotency-Key`, fixed retry storms, untimed HTTP, `@Transactional` external I/O & async blocking (**FaultChoke**)
7. Multi-GB crash log triage & circular dependency cutting (**LogSieve** & **CycleCut**)

---

## Complementary Free GitHub Actions (CI Gates)

Pair **local pre-commit feedback** (15–60 ms inside your IDE & AI agent via MCP) with **pull-request enforcement in CI** using all **6/6 live, free, open-source GitHub Marketplace Actions**:

| Gate Domain | Free GitHub Action (PR Enforcement) | Paired JetBrains Plugin + Local MCP |
| :--- | :--- | :--- |
| **AI Patch, Secrets & Supply Chain** | **[PastLiiight/diffvise-ai-patch-gate-action](https://github.com/PastLiiight/diffvise-ai-patch-gate-action)** | [DiffVise (#37455)](https://plugins.jetbrains.com/plugin/37455-diffvise--ai-patch-audit-supply-chain-gate--mcp) |
| **Zero-Downtime SQL & Lock DDL** | **[PastLiiight/schemabrace-migration-gate-action](https://github.com/PastLiiight/schemabrace-migration-gate-action)** | [SchemaBrace (#37458)](https://plugins.jetbrains.com/plugin/37458-schemabrace--zero-downtime-migration-lock-gate--mcp) |
| **Cloud FinOps & LLM Spend Bombs** | **[PastLiiight/burnvalve-finops-gate-action](https://github.com/PastLiiight/burnvalve-finops-gate-action)** | [BurnValve (#37459)](https://plugins.jetbrains.com/plugin/37459-burnvalve--cloud-finops-ai-spend-gate--mcp) |
| **API Contract Breaking Changes** | **[PastLiiight/speccinch-contract-gate-action](https://github.com/PastLiiight/speccinch-contract-gate-action)** | [SpecCinch (#37460)](https://plugins.jetbrains.com/plugin/37460-speccinch--api-contract-breaking-change-gate--mcp) |
| **PII / HIPAA / PCI-DSS Log Leaks** | **[PastLiiight/piiweir-compliance-gate-action](https://github.com/PastLiiight/piiweir-compliance-gate-action)** | [PiiWeir (#37461)](https://plugins.jetbrains.com/plugin/37461-piiweir--pii-hipaa-pci-data-flow-leak-gate--mcp) |
| **Idempotency, Retry Storms & Concurrency** | **[PastLiiight/faultchoke-reliability-gate-action](https://github.com/PastLiiight/faultchoke-reliability-gate-action)** | [FaultChoke (#37470)](https://plugins.jetbrains.com/plugin/37470-faultchoke--idempotency-retry-storm--concurrency-gate--mcp) |

---

## Official MCP Registry & Glama Directory

- **Official MCP Registry**: Live at [`io.github.PastLiiight/local-precommit-mcp-gates`](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.PastLiiight%2Flocal-precommit-mcp-gates/versions/latest) via schema-validated [`server.json`](server.json) and GitHub Actions OIDC (`mcp-publisher`).
- **Glama MCP Directory**: Live at [glama.ai/mcp/servers/PastLiiight/local-precommit-mcp-gates](https://glama.ai/mcp/servers/PastLiiight/local-precommit-mcp-gates) with schema-validated [`glama.json`](glama.json) and a hardened non-root [`Dockerfile`](Dockerfile).

### Try Online on Glama MCP Directory & Inspector

<a href="https://glama.ai/mcp/servers/PastLiiight/local-precommit-mcp-gates">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/PastLiiight/local-precommit-mcp-gates/badge" alt="Past Light Local Pre-Commit MCP Gates MCP server" />
</a>

Visit the [Glama MCP Server Listing](https://glama.ai/mcp/servers/PastLiiight/local-precommit-mcp-gates) before installing locally to:

- browse the server's tools and check its quality score
- test the server online using [Glama MCP Inspector](https://glama.ai/mcp/inspector)

---

## Enterprise Self-Hosted MCP & Team Offline Licensing

- **Local Workstation `stdio` vs. Shared Production MCP**: The 8 JetBrains plugins in this repository provide zero-port local `stdio` pre-commit gates for individual developer workstations—keeping credentials off the network during local coding.
- **Multi-Team Production Delivery**: Organizations needing shared internal MCP infrastructure (self-hosted **Streamable HTTP + OAuth identity binding + centralized audit log Docker** containers) or an independent security audit of an existing MCP server can review fixed-scope deliverables at **[pastlight.dev/ai-rescue.html](https://pastlight.dev/ai-rescue.html)** (`$490` MCP Security Audit · `$1,800–$3,500` private Docker container delivery).
- **Air-Gapped & Team Offline Licensing**: Engineering teams requiring direct-invoice multi-seat bundles, offline IDE plugin deployment, or custom `.yml` RE2/J rule packs can reach us via **[pastlight.dev](https://pastlight.dev/)** or **[pastlight.dev/ai-rescue.html](https://pastlight.dev/ai-rescue.html)**—all private container builds and reviews run strictly against sanitized OpenAPI, SQL, or DTO schemas with zero production data access.

---

## License & Legal

- The standalone Python `stdio` MCP server (`mcp_server.py`), `generate_mcp_config.py`, and configuration templates in this repository are released under the [MIT License](LICENSE).
- Optional JetBrains Marketplace plugins (Free Forever core + optional Pro): [Privacy Policy](https://pastlight.dev/privacy.html) · [EULA](https://pastlight.dev/eula.html) · [Past Light](https://pastlight.dev)
