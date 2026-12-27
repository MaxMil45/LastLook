# Checks for Claude Code

`lastlook claude` makes Claude Code check what it is about to publish on GitHub: pull requests, issues,
comments, reviews, gists, files and merges. It is off until you turn it on.

```sh
lastlook claude        # shows what would change
lastlook claude --yes  # turns it on
lastlook claude --remove --yes  # turns it off
```

## Checking Claude Code hooks

Run `lastlook doctor` or `lastlook setup <folder> --yes` from the directory where you
start Claude Code. The Claude line describes that directory, even when you list other
folders for Git checks. LastLook reads the user settings, then `.claude/settings.json`
and `.claude/settings.local.json`. The last explicit `disableAllHooks` wins, including
`false`. If a file disables hooks, review that setting in the named file.

On Windows both project files come from the starting directory. On macOS and Linux,
Claude Code also reads the main checkout's local file last, including in subfolders
and linked worktrees, subject to [the home and ownership exceptions](https://code.claude.com/docs/en/settings#where-claude-code-keeps-the-local-file-in-a-git-repository).

If a file is unreadable or invalid, status shows as unknown until you fix it. Managed
settings and command-line options are not read, and `/hooks` in Claude Code shows what
a session really uses. Neither command edits Claude settings.

## Updating Claude Code checks

After installing a newer LastLook, run `lastlook doctor`. If the hook is outdated or its
executable has moved, preview the change with `lastlook claude --update` and apply it with
`lastlook claude --update --yes`. This refreshes the installed hook without changing other
settings or your checking preferences. It leaves a current hook alone. For first-time setup,
use `lastlook claude --yes`.

LastLook checks gist descriptions, filenames and contents (`create_gist`, `update_gist`).
It also checks single-field issue and pull request title and body edits, edited conversation
comments, custom issue text fields, pending review submissions and review comments.
T3 Code's own tools are checked as well: the titles, descriptions, comments, reviews, labels and branch
names in `pull_request_create`, `pull_request_update`, `pull_request_respond`, `pull_request_review`,
`comment_on_issue` and `create_issue`. A field LastLook does not know gives a notice.
Text files attached with `gh release create` or `gh release upload` are checked like files in a push. Other
files, such as programs, zips and photos, give a notice. `gh` is also found after `if`, `while`, `until`,
`sudo`, `winpty` and `stdbuf`.
Credit rules apply to published messages and descriptions, never to file contents.
Gists use your personal settings without exceptions from the current repository.

## Secrets in Claude Code

With [gitleaks](https://github.com/gitleaks/gitleaks#stdin) installed, the Claude Code hook checks
the text it can read, including titles, comments, commit messages and GitHub MCP file contents.
It sends them through one local pipe per tool call. It saves no copy and reports the rule and
location without showing the key. If gitleaks is missing, fails or takes longer than 15 seconds,
the hook says secrets were not checked. Other checks still apply.

For a matching checkout, the hook uses its gitleaks settings. For MCP files it also uses the original
path and line for `lastlook allow` and `.gitleaksignore` exceptions, and honours path allowlists.
Gitleaks sees one stream without filenames, so rules that require a filename to detect a key or
combine path and content conditions can differ from a push. Calls targeting a different repo or
several checkouts use no checkout-specific exceptions.
