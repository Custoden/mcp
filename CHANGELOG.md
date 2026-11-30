# Changelog

All notable changes to the Custoden MCP server. Versions follow [Semantic Versioning](https://semver.org).

## [0.1.0] - 2026-11-30

### Added

- MCP server over stdio with six read-only tools: `check_package`, `check_packages`, `analyze_workflow`, `analyze_ci_files`, `scan_repository` and `scan_recent_runs`.
- Packages that do not exist are reported as a result with a warning about slopsquatting, not as an error.
