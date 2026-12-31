# Privacy Policy

**Effective Date:** December 13, 2026  
**Project:** `firestore-guard-mcp` (`https://firestore-guard-mcp.vercel.app/`) · [Source on GitHub](https://github.com/Adjureee/firestore-guard-mcp)  
**Canonical URL:** https://firestore-guard-mcp.vercel.app/privacy

## Summary

`firestore-guard-mcp` is a 100% local, offline static analyzer and Model Context Protocol (MCP) server for `firestore.rules` and `firestore.indexes.json`. We do **not** collect, store, transmit, or sell any personal data, telemetry, or source files.

## Data We Process Locally

When you invoke the CLI or MCP tools (`audit_firestore_rules`, `audit_firestore_indexes`, `audit_firestore_project`), the tool processes only:

- Raw rules or index content passed directly in tool arguments, or
- Local files (`firestore.rules`, `firestore.indexes.json`, `firebase.json`) at the `filePath` or `projectDir` you explicitly specify.

All parsing and analysis occur strictly in-memory on your local machine. Results are returned directly to your terminal or MCP host over `stdio` and are never persisted or sent elsewhere by `firestore-guard-mcp`.

## Network & Third-Party Sharing

- **Zero outbound network requests:** `firestore-guard-mcp` makes no HTTP/HTTPS calls and uses no remote APIs.
- **Zero telemetry or analytics:** No usage metrics, crash reports, IP addresses, or identifiers are collected.
- **Zero third-party sharing:** No data is shared with any third party.

## Contact

If you have questions or security concerns, please open an issue at:  
https://github.com/Adjureee/firestore-guard-mcp/issues
