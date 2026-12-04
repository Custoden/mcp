# Changelog

All notable changes to the Custoden MCP server. Versions follow [Semantic Versioning](https://semver.org).

## [0.3.0] - 2026-12-04

### Added

- Uses your free Custoden account when you have run `npx custoden login`, or when `CUSTODEN_API_KEY` is set. Signed-in requests have no rate limits. The sign-in is picked up without restarting the server.

### Changed

- Rate limit errors tell the agent that `npx custoden login` removes the limits.
- Higher limits without an account: 30 units per minute, 500 per day and 6 repository scans per hour.

## [0.2.3] - 2026-12-01

### Added

- Listed in the official MCP Registry as `io.github.Custoden/mcp`.

## [0.2.2] - 2026-11-30

### Changed

- Tool descriptions and the README reflect the higher free limits: 4 repository scans per hour (was 2), 20 units per minute and 300 per day.

## [0.2.1] - 2026-11-30

### Fixed

- The server instructions now tell agents when to use `analyze_ci_files` and `scan_recent_runs`.

## [0.2.0] - 2026-11-30

### Added

- `scan_lockfile` checks every package in a lockfile, including transitive dependencies, for known malware and vulnerabilities. It reads the lockfile from a local path, so the agent does not have to paste it.

## [0.1.0] - 2026-11-30

### Added

- MCP server over stdio with six read-only tools: `check_package`, `check_packages`, `analyze_workflow`, `analyze_ci_files`, `scan_repository` and `scan_recent_runs`.
- Packages that do not exist are reported as a result with a warning about slopsquatting, not as an error.
