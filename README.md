![TinTrace: zero-storage agent forensics](https://github.com/tinspace/tintrace-action/raw/main/docs/media/tintrace-hero.svg)

# TinTrace Zero-Storage Agent Forensics MCP & Action

[![TinTrace MCP server on Glama](https://glama.ai/mcp/connectors/io.github.tinspace/tintrace/badges/score.svg)](https://glama.ai/mcp/connectors/io.github.tinspace/tintrace)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub_Marketplace-TinTrace_Action-2ea44f?logo=github)](https://github.com/marketplace/actions/tintrace-cassette-verify-diff-gate)
[![Cursor / Grok-Build Plugin](https://img.shields.io/badge/Plugin_Directory-TinTrace_MCP-111827)](https://grok-build.directory/plugins/tintrace-zero-storage-agent-forensics)
[![MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.tinspace%2Ftintrace-6366f1)](https://registry.modelcontextprotocol.io/)
[![GitHub Release](https://img.shields.io/github/v/release/tinspace/tintrace-action?label=Rust%20CLI&color=fbbf24)](https://github.com/tinspace/tintrace-action/releases/tag/v0.1.1)
[![npm @tinspace/tintrace-hono](https://img.shields.io/npm/v/%40tinspace%2Ftintrace-hono?label=npm%20%40tinspace%2Ftintrace-hono&color=fbbf24)](https://www.npmjs.com/package/@tinspace/tintrace-hono)
[![TinLab 100/100 Agent Ready](https://img.shields.io/badge/TinLab_Readiness-100%2F100_Agent_Ready-22c55e)](https://tinlab.dev/ratings)

> **Zero-storage black-box recorder, tamper-evident verifier, structural diff gate, and scenario exporter for MCP, A2A v1.0, and x402 v2.**
> [Browser Viewer (tintrace.dev)](https://tintrace.dev) · [Official MCP Registry](https://registry.modelcontextprotocol.io/) · [Rust CLI v0.1.1](https://github.com/tinspace/tintrace-action/releases/tag/v0.1.1) · [npm SDK](https://www.npmjs.com/package/@tinspace/tintrace-hono) · [TinLab 100/100 Ratings](https://tinlab.dev/ratings) · [Glama Connector](https://glama.ai/mcp/connectors/io.github.tinspace/tintrace)

Public distribution repository for the **TinTrace** GitHub Action (`tinspace/tintrace-action`), prebuilt CLI release binaries, and `@tinspace/*` TypeScript SDKs.

| Hosted MCP | Forensics Tools | Browser Privacy | Storage Bindings | Protocols |
| --- | --- | --- | --- | --- |
| `https://api.tintrace.dev/mcp` | `4` tools (`outputSchema` + `structuredContent`) | `connect-src 'none'` (`0` bytes uploaded) | `0` D1, `0` KV, `0` R2 | MCP `2025-11-25`, A2A v1.0, x402 v2 |

---

## 1. 30-Second Zero-Upload Browser Viewer Quickstart

Inspect and cryptographically verify `.tintrace` recordings directly in your browser with **zero network uploads** (`Content-Security-Policy: connect-src 'none'`):

1. Open [tintrace.dev](https://tintrace.dev).
2. Drag-and-drop any `.tintrace` JSONL cassette — or load any of the **6 built-in sample cassettes** (MCP, A2A v1.0, x402 v2, Tinplate guardrail blocks).
3. Local WebCrypto verifies the **SHA-256 RFC 8785 JCS hash chain** and **Ed25519 checkpoint signatures** inside your browser tab (`0` bytes leave your machine).

---

## 2. Hosted Streamable HTTP MCP (`https://api.tintrace.dev/mcp`)

TinTrace supports **Streamable HTTP MCP** (`2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`, `2026-07-28`) with zero storage bindings (`0` D1, `0` KV, `0` R2).

### Claude Desktop / Cursor / Windsurf (`mcpServers`)

```json
{
  "mcpServers": {
    "tintrace": {
      "url": "https://api.tintrace.dev/mcp"
    }
  }
}
```

### VS Code (`.vscode/mcp.json`)

```json
{
  "servers": {
    "tintrace": {
      "type": "http",
      "url": "https://api.tintrace.dev/mcp"
    }
  }
}
```

---

## 3. Complete 4-Tool Forensics Reference

| Tool | Auth | When to Use | Inputs (`<= 2 MB`) | `outputSchema` / `structuredContent` Returns |
| --- | --- | --- | --- | --- |
| `verify_cassette` | None | **Run first** to verify SHA-256 JCS hash chain & Ed25519 checkpoints (not for diagnosis/diffs/export). | `cassette` (`.tintrace` JSONL) | `status` (`valid`, `valid_unsigned`, `incomplete`, `tampered`, `invalid_format`), `complete`, `tamper_detected`, `frame_count`, `checkpoint_count`, `verified_through_checkpoint`, `uncheckpointed_tail_frames`, `errors[]` |
| `explain_failure` | None | Diagnose guardrail blocks, JSON-RPC `body.error`, or unsettled `x402_settlement` in a **single run**. | `cassette` (`.tintrace` JSONL) | `frame_count`, `incident_count`, `incidents[]` (`{seq, kind, proto, body}`) |
| `diff_runs` | Optional HTTP `X-TinSuite-Key` / `Payment-Signature` header if paywalled | Compare **two runs** (`baseline` vs `candidate`) for protocol/guardrail/HMAC regressions. | `baseline`, `candidate` (`.tintrace` JSONL) | `severity` (`clean`/`breaking`), `baseline_frame_count`, `candidate_frame_count`, `matched_hmac_tags`, `changes[]` |
| `export_scenario` | None | Convert request frames (`http_request`, `x402_requirements`, `jsonrpc` with `method`) into TinLab CI YAML. | `cassette`, `suite_name?` (default `"tintrace-exported-suite"`) | `suite_name`, `scenario_count`, `yaml` (`version: 1` targeting `sandbox.tinlab.dev`) |

---

## 4. Rust CLI & TypeScript Capture SDKs

![TinTrace CLI & Forensics Demo](https://github.com/tinspace/tintrace-action/raw/main/docs/media/tintrace-cli-forensics.gif)

### Install CLI & Capture SDKs
```bash
# Prebuilt 4-platform Rust CLI binaries (Linux, macOS, Windows):
# https://github.com/tinspace/tintrace-action/releases/tag/v0.1.1

# Capture middleware, proxy & redaction tap
npm install @tinspace/tintrace-hono @tinspace/tintrace-proxy @tinspace/tintrace-tap @tinspace/suite-auth
```

### CLI Forensics Workflow
```bash
# 1. Verify cryptographic integrity
tintrace verify session.tintrace

# 2. Correlate guardrail, RPC, and settlement failures
tintrace correlate session.tintrace

# 3. Structural regression diff between baseline and candidate runs
tintrace diff baseline.tintrace candidate.tintrace

# 4. Export repeatable TinLab Chaos Suite YAML manifest
tintrace export-scenario session.tintrace --name prod-regression > suite.yaml
```

### TypeScript SDKs

| Package | Description |
| --- | --- |
| `@tinspace/tintrace-hono` | Hono middleware & redaction/event spool primitives |
| `@tinspace/tintrace-proxy` | Zero-storage recording proxy middleware |
| `@tinspace/tintrace-tap` | Tinplate guardrail & MCP/A2A/x402 tap recorder |
| `@tinspace/suite-auth` | Unified Tin Suite API key & x402 v2 sandbox authorization helpers |

---

## 5. GitHub Action Usage

```yaml
- uses: tinspace/tintrace-action@v0.1.1
  with:
    mode: diff
    baseline: ./cassettes/baseline.tintrace
    cassette: ./cassettes/candidate.tintrace
    fail_on_breaking: "true"
```

### Modes

- `verify`: Verify cassette hash chain and Ed25519 checkpoint signatures.
- `diff`: Verify candidate cassette and run structural diff against `baseline`.
- `replay-dry-run`: Verify cassette and validate sandbox-only replay plan.

---

## 6. Glama, Zero-Storage Security, License & Service Policy

- **Hosted Streamable HTTP MCP:** [`https://api.tintrace.dev/mcp`](https://api.tintrace.dev/mcp) (`4` stateless forensics tools, `outputSchema` + `structuredContent`, `100/100` Grade A)
- **Official MCP Registry & Glama:** `io.github.tinspace/tintrace` ([registry.modelcontextprotocol.io](https://registry.modelcontextprotocol.io/)) · [Glama Directory](https://glama.ai/mcp/connectors/io.github.tinspace/tintrace)
- **Zero Storage Bindings:** Both `tintrace.dev` and `api.tintrace.dev` run with **zero** D1, KV, or R2 bindings; all MCP and REST operations execute purely in memory.
- **Trust & Security:** See [SECURITY.md](./SECURITY.md) for coordinated vulnerability disclosure (do **not** file security vulnerabilities as public GitHub issues). [Security Center](https://tintrace.dev/security) · [GDPR](https://tintrace.dev/security/gdpr) · [Privacy](https://tintrace.dev/privacy) · [Support](https://tintrace.dev/support) (`support@tinspace.dev` / `security@tinspace.dev`)
- **License:** MIT — see [LICENSE-MIT](./LICENSE-MIT).
- **Service Policy:** Self-serve TinTrace APIs, MCP endpoints, CLI, and SDKs are provided **as-is, best-effort, no SLA unless agreed in a written Business/Enterprise contract.**
- **Sibling Suite:** [Tinplate](https://tinplate.dev) · [TinLab](https://tinlab.dev) · [Tinspace](https://tinspace.dev)
