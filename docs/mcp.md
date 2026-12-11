# MCP

The MCP client layer uses the official stable TypeScript SDK v2 packages (`@modelcontextprotocol/client` 2.x), with Streamable HTTP and stdio transports. YAML server definitions expose transport, explicit environment, permissions, trust state, allowlisted tools, and timeout.

## Trust boundary

MCP servers are external principals. Discovery does not authorize execution. A discovered tool is filtered by the server allowlist, adapted into a normal `ToolDefinition`, assigned risk metadata, and subjected to the same schema, permission, policy, timeout, redaction, and audit pipeline as a local tool. Results return to the model only as untrusted data.

```mermaid
flowchart LR
  A[MCP server] --> B[Official SDK transport]
  B --> C[Response validation]
  C --> D[Tool adapter]
  D --> E[ToolExecutor]
  E --> F[Untrusted prompt layer]
```

Malformed tool results without `content` or `structuredContent` fail with `MCP_MALFORMED_RESPONSE`. Connections track `disconnected`, `connecting`, `connected`, `failed`, and `closed` states. Resources and prompts use separate adapters and do not bypass the trust model.

The sample `mcp-servers/public-search.yaml` is inspection-only and uses a non-routable placeholder URL.

`mcp-servers/floo.yaml` defines the hosted [Floo](https://getfloo.com/docs/guides/mcp) MCP server at `https://api.getfloo.com/mcp` (Streamable HTTP). Floo lets an agent build and run production web apps, with hosting, Postgres, auth, scheduled jobs, and storage managed through MCP. The definition stays untrusted, declares `network.read` and `network.write` permissions, and allowlists a bounded subset of Floo tools (`list_orgs`, `list_apps`, `plan_deploy`, `create_app`, `get_app_status`, `list_deploys`, `get_deploy`, `get_logs`); destructive and secret-handling tools such as `promote_app`, `rollback_deploy`, and `set_env_var` are deliberately excluded. Set `FLOO_KEY` to a Floo API key in the environment: Floo accepts it as an `Authorization: Bearer` header for headless use, and also supports OAuth sign-in. Note that the current Streamable HTTP transport does not yet forward definition `env` values as request headers, so a live connection needs that header plumbing (or OAuth support) in `OfficialMcpConnection`; until then the definition is validated by `pnpm mawl doctor` and inspectable like any other server, but does not authenticate on its own. Floo offers a 7-day free trial.
