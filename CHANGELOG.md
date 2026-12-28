# Changelog

Notable changes to LastLook.

## 0.5.0 (unreleased)

- **Identifiable builds:** `lastlook --version` and the top of `lastlook doctor` now show the Git revision and whether a build came from an untagged or modified checkout, falling back to the package version when built without Git metadata.
- **Setup ends with active checks:** `lastlook setup --yes` now reads back which checks are on, partly on, unknown, or off on this computer, with the step to turn each missing check on.
- **Project-aware Claude Code hook status:** `lastlook doctor` and `lastlook setup` now read project-level Claude Code settings (`.claude/settings.json`, `.claude/settings.local.json`, and the main checkout's local file on macOS and Linux) when reporting whether hooks are active, disabled, or unreadable.
- **More accurate new-project hook checks:** `lastlook doctor` and `lastlook setup` now report when new-project hooks are overridden by another `core.hooksPath` or point to a moved `lastlook` executable.
- **Personal email checks in `lastlook text`:** `lastlook text` now warns on listed personal email addresses in addition to AI credits, paths, and secrets.
- **Labelled test set:** Added a 173-case labelled test set (`tests/labelled.rs`) measuring detection coverage and false alarms across commits, files, photos, Office files, PDFs, text, and Claude Code hooks.
- **More AI credit lines:** Credits from Amp, opencode, Junie, Windsurf, Kiro and Gemini's `noreply@google.com` address, the lines Jules and Cursor Bugbot add to pull requests, footers that name a Claude model, `Assisted-by: Claude:model`, "This PR was generated with ..." and sign-offs or reviews made with an AI tool's own address are now found. People who share a name with a tool still pass.
- **Secrets are still checked on a busy computer:** The check for a commit message or one Claude Code call now waits up to 15 seconds for gitleaks instead of 3. It normally takes under a second. Before, a busy computer could skip the check and say so only in a notice.
- **More hidden names and places:** A longitude without a latitude, and an author saved in a photo's or PDF's XMP details, are now found.
- **Cleaned WebP pictures stay upright:** Cleaning a simple WebP photo that is stored sideways now keeps the note that turns it, in a form that other programs read.
- **Hook status is more exact:** A hook that only mentions "hook pre-commit" no longer counts as LastLook, and Git's template folder is recognised however its path is written.
- **Speaker notes are not missed** after an empty slide number.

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
