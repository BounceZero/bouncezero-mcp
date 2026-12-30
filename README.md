# BounceZero Official MCP Server (`bouncezero-mcp`)

[![BounceZero MCP Server on Glama](https://glama.ai/mcp/servers/BounceZero/bouncezero-mcp/badges/score.svg)](https://glama.ai/mcp/servers/BounceZero/bouncezero-mcp)

Give **Claude Desktop**, **Cursor**, **Windsurf**, **VS Code Copilot**, **Cline**, and custom AI GTM Agents deterministic email verification, synchronous 100 email batch cleaning, and MX Secure Email Gateway intelligence (`Mimecast`, `Proofpoint`, `Microsoft 365`, `Google Workspace`, `Yahoo`) with `$0` charged on `unknown` verdicts.

Built by **BOUNCEZERO LTD** (England & Wales Co. No. `17153835`, UK ICO `ZC132839`). Ships with both **zero dependency Node.js (`index.js`)** and **zero dependency Python (`server.py`)** runtimes.

## Zero Download Quick Setup (Claude Desktop, Cursor, Windsurf)

1. Grab your free API key (`100` monthly credits included) at `https://app.bouncezero.io/integration`.
2. Add `bouncezero` to your `claude_desktop_config.json` or `.cursor/mcp.json` (runs directly via `npx` with zero manual download):

```json
{
  "mcpServers": {
    "bouncezero": {
      "command": "npx",
      "args": ["-y", "github:BounceZero/bouncezero-mcp"],
      "env": {
        "BOUNCEZERO_API_KEY": "bz_live_YOUR_API_KEY"
      }
    }
  }
}
```

Once installed from `npm` (`npm install -g bouncezero-mcp`) or `uvx` (`uvx --from git+https://github.com/BounceZero/bouncezero-mcp bouncezero-mcp`), you can also invoke `bouncezero-mcp` directly.

## 5 Deterministic MCP Tools Exposed

1. `verify_email`: Real time 5 stage SMTP, MX, disposable, catch all, and gateway verification (`65+` fields, `$0` on `unknown`).
2. `verify_email_batch`: Synchronously verify up to `100` email addresses in one call with per address scores and summary counts.
3. `inspect_domain_mx`: Fingerprint MX infrastructure (`Google Workspace`, `Microsoft 365`, `Mimecast`, `Proofpoint`, `Yahoo`), SPF, DMARC, and catch all risk.
4. `analyze_email_list`: Pre scan list syntax, role based addresses, and provider mix.
5. `submit_or_check_bulk_job`: Queue up to `10,000` emails asynchronously or poll completion status by `job_id`.

## Online Inspection on Glama

Browse the full tool schema, quality score, and test `bouncezero-mcp` online on the [Glama MCP Server Directory](https://glama.ai/mcp/servers/BounceZero/bouncezero-mcp):

* Inspect all 5 tool schemas and server quality checks at `https://glama.ai/mcp/servers/BounceZero/bouncezero-mcp`
* Test calls interactively in your browser via [MCP Inspector](https://glama.ai/mcp/inspector)

## Documentation & Support

* Guide: `https://bouncezero.io/mcp-email-verification`
* API Docs: `https://docs.bouncezero.io`
* Support: `support@bouncezero.io`
