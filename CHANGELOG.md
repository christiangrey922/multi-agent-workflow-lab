# Changelog

All notable changes to this project will be documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions use [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Deterministic `PromptInjectionScanner` signals for untrusted user, tool, MCP, and child-agent prompt layers.
- Structured `security.prompt_injection.detected` trace events with source, category, severity, indicator IDs, and content hashes.
- Focused scanner, benign-negative, trace-emission, and MCP-resource integration tests plus expanded red-team fixtures.
- Floo MCP server definition (`mcp-servers/floo.yaml`) with a scoped, allowlisted tool subset, documented in `docs/mcp.md`.

## [0.1.0] - 2026-08-12

### Added

- Typed multi-agent runtime, task graph, bounded scheduling, explicit delegation, loop prevention, cancellation, and result integration.
- Controlled tool pipeline with validation, permissions, contextual policy, approval, sandbox routing, redaction, timeout, and audit events.
- Official MCP stdio and Streamable HTTP client adapters plus deterministic in-memory connectors.
- Runtime-issued identities, local development authentication, deny-by-default permissions, context boundaries, secret references, and prompt provenance.
- Versioned and hash-protected prompt registry with strict processing and sixteen reusable prompt assets.
- JSON, YAML, Markdown, text, and structured-task parsers.
- In-memory, SQLite, and JSONL trace storage; task trees, Mermaid graphs, metrics, monitors, resource budgets, and cost estimates.
- Deterministic delegation evaluation, optional model judge, assertion DSL, YAML tests, scenario runner, seeded fault injection, run comparison, prompt regression, and guarded replay.
- Nine workflow examples, bad/good-orchestrator fixtures, eleven red-team prompts, and a no-key mock demo.
- Forty-four deterministic tests, including twenty dedicated security tests and the mandatory end-to-end execution chain.
