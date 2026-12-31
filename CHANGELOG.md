# Changelog

## 2.0.0

Version 1.0.0 could give 100/100 to rules that let strangers in. Expect new findings and lower scores for some projects.

### Breaking changes

- **A file that was not read in full gets no grade.** `summary.score` and `summary.grade` are then `null`, and the text output says "not graded". This covers an empty or cut-off rules file, a file without a `service cloud.firestore` block, and JSON that is not an indexes file. TypeScript code that reads `score` or `grade` has to handle `null`.
- **`--fail-on` also exits with code `1` when a file is not graded**, at every level.
- **A rules or indexes file that you name but that does not exist is an error** (exit code `2`). Before, it was skipped, so a typo could pass in CI. This also applies to files that `firebase.json` names.

### Added

- `FS-RULE-015`: a user can create a document in another user's name.
- `FS-RULE-016`: a statement is malformed, recursive or nested too deeply to analyze.
- SARIF v2.1.0 output for GitHub code scanning: `--format text|json|sarif`, and `formatSarif` in the TypeScript API.
- The `harden_firestore_rules` MCP prompt.
- `// firestore-guard-disable-next-line FS-RULE-...` comments, for the rules they name.
- Project audits say what they left out, such as a second database.

### Fixed

- Every way to satisfy a condition is checked, so `isAdmin() || isSignedIn()` is reported.
- Helper functions are expanded with the arguments of each call, `let` bindings and the scope they are defined in.
- A condition counts as an identity check only when it proves who is calling.
- The MCP size limit of 1 MiB also covers files that the project tool finds.
