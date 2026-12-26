# Changelog

Notable changes to LastLook.

## 0.5.0 (unreleased)

- **Identifiable builds:** `lastlook --version` and the top of `lastlook doctor` now show the Git revision and whether a build came from an untagged or modified checkout, falling back to the package version when built without Git metadata.
- **Setup ends with active checks:** `lastlook setup --yes` now reads back which checks are on, partly on, unknown, or off on this computer, with the step to turn each missing check on.
- **Project-aware Claude Code hook status:** `lastlook doctor` and `lastlook setup` now read project-level Claude Code settings (`.claude/settings.json`, `.claude/settings.local.json`, and the main checkout's local file on macOS and Linux) when reporting whether hooks are active, disabled, or unreadable.
- **More accurate new-project hook checks:** `lastlook doctor` and `lastlook setup` now report when new-project hooks are overridden by another `core.hooksPath` or point to a moved `lastlook` executable.
- **Personal email checks in `lastlook text`:** `lastlook text` now warns on listed personal email addresses in addition to AI credits, paths, and secrets.
- **Labelled test set:** Added a 163-case labelled test set (`tests/labelled.rs`) measuring detection coverage and false alarms across commits, files, photos, Office files, PDFs, text, and Claude Code hooks.

## 0.4.0

- Grouped repeated findings and added `--list` to expand every finding.
- Added `lastlook doctor` and `--private-email` in `lastlook setup`.
- Added `lastlook github --secrets` and a per-repo summary for `lastlook github`.
- Added `lastlook claude` (opt-in PreToolUse hook for `gh` commands, GitHub MCP tools, and T3 Code pull request/issue tools), with `--update` and `--remove`.
- Added secret and personal email checks on commit messages, annotated tag messages, and `lastlook text`.
- Added filename username checks, personal email checks inside files, and warnings for `.env`, private keys, and personal assistant settings files.
- Added release downloads and SHA-256 checksums.

## 0.3.0

- Added PDF inspection, `lastlook github` history checks, and photo cleaning (`lastlook clean`).
