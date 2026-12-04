# Custoden MCP server

Lets AI coding agents check dependencies and CI pipelines before they use them. The agent checks an npm or PyPI package before installing it, reviews GitHub Actions workflows as it writes them, and can scan a public repository on request.

AI assistants sometimes suggest packages that do not exist, and attackers register those names (slopsquatting). With this server the agent finds out before it runs `npm install`.

It calls the free [Custoden API](https://docs.custoden.com). No account or API key, and no runtime dependencies. Published on npm as [`@custoden/mcp`](https://www.npmjs.com/package/@custoden/mcp).

[![Add to Cursor](https://cursor.com/deeplink/mcp-install-dark.svg)](https://cursor.com/en/install-mcp?name=custoden&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIkBjdXN0b2Rlbi9tY3AiXX0=) [![Custoden/mcp MCP server](https://glama.ai/mcp/servers/Custoden/mcp/badges/score.svg)](https://glama.ai/mcp/servers/Custoden/mcp)

## Tools

| Tool | What it does |
|---|---|
| `check_package` | Malware, install-time code, typosquatting, new or unpopular releases and known vulnerabilities for one npm or PyPI package |
| `check_packages` | The same for up to 10 packages |
| `scan_lockfile` | Known malware and vulnerabilities in every package of a lockfile, including transitive dependencies. Reads the file from a local path, or takes its content |
| `analyze_workflow` | Secret theft, script injection, untrusted checkouts, risky actions and missing permissions in a GitHub Actions workflow |
| `analyze_ci_files` | Credential theft and campaign indicators in up to 10 files that run during CI (package scripts, `setup.py`, `conftest.py`, Makefiles, shell scripts) |
| `scan_repository` | Vulnerable, outdated and unused dependencies, workflows and CI files of a public GitHub repository |
| `scan_recent_runs` | Workflows that actually ran in a public repository, including ones removed or force-pushed away afterwards |

All tools are read-only.

## Install

Requires Node.js 20 or later.

### Cursor

Click **Add to Cursor** above, or add this to `~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project):

```json
{
  "mcpServers": {
    "custoden": {
      "command": "npx",
      "args": ["-y", "@custoden/mcp"]
    }
  }
}
```

### Claude Code

```bash
claude mcp add custoden -- npx -y @custoden/mcp
```

### Claude Desktop

Add the same `mcpServers` entry as for Cursor to `claude_desktop_config.json` (Settings, Developer, Edit Config).

### VS Code

Add this to `.vscode/mcp.json`:

```json
{
  "servers": {
    "custoden": {
      "command": "npx",
      "args": ["-y", "@custoden/mcp"]
    }
  }
}
```

### Other clients

Any client that supports stdio servers can run `npx -y @custoden/mcp`.

## Example

Ask your agent to add a dependency, and it checks it first:

```
npm expres@0.0.5: verdict review, risk medium. Review the findings before installing.
Findings:
- [medium] Name resembles popular package "express". "expres" differs from the widely used "express" by one or two characters. Confirm you meant this package.
```

```
PyPI package "reqeusts-ai" does not exist. If an AI assistant suggested this name, do not install it: unregistered names can be claimed by attackers (slopsquatting).
```

To make checking automatic, add a line to your agent rules, for example in `AGENTS.md`:

```
Before adding or installing an npm or PyPI package, check it with the custoden check_package tool.
```

## Rate limits

The API is free. Without an account it is limited per IP address: 30 units per minute and 500 per day, and 6 repository scans per hour. See [Rate limits](https://docs.custoden.com/getting-started/rate-limits). When a limit is hit, the tool returns the error with the number of seconds to wait.

To remove the limits, connect a free account once:

```bash
npx custoden login
```

This opens custoden.com, where you sign in with an email code and approve the connection. The MCP server picks up the saved sign-in automatically, without a restart or any configuration, and it does not expire. Your [dashboard](https://custoden.com/dashboard) shows what your agents scanned. Where you cannot run the CLI, create an API key on the dashboard and set it as `CUSTODEN_API_KEY` in the server's `env`.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `CUSTODEN_API_KEY` | none | API key from the [dashboard](https://custoden.com/dashboard). Optional: without it, the server uses the `npx custoden login` sign-in if there is one |
| `CUSTODEN_API_URL` | `https://api.custoden.com` | API base URL |

## Privacy

Package names, lockfiles, workflows and files the agent sends are analyzed in memory and not stored. When you are signed in, your account keeps daily counts of how much was scanned, not what. `scan_lockfile` only reads files named like a supported lockfile. See the [privacy policy](https://custoden.com/privacy).

## Development

```bash
npm ci
npm run typecheck
npm test
```

## License

[MIT](LICENSE)
