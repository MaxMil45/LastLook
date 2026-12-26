# LastLook

**Finds what you did not mean to share, including what a normal diff cannot show you.**

A photo's location. A comment left in a Word file. Your real username inside a file Git calls "binary".
Claude added as a co-author. LastLook checks for these before every push, and in any file you
right-click.

```text
PUSH STOPPED: 2 problems in 3 new commits

  Claude is credited             commit a4f91c2e  in the message
                                 id 5d0c1f6a92be7743
  Your username in a path        commit b81e04d7  docs/setup.md line 19
                                 id 91ab3f0c55d2e860

  3 commits use your personal email.

To fix:
  Credit: remove it from the message, unless this project asks for AI help to be credited.
  Path: use an example name instead, such as C:\Users\you.
  Change the commit itself (git commit --amend for the latest, git rebase -i for older ones).
  A new commit on top is not enough: the old one would still be published.
  False alarm? lastlook allow <id> --reason "why it is fine"

Checked: AI credit, file paths, file names, email, secrets.
```

It runs by itself each time you `git push`. Your files are never sent anywhere.

## What it looks for

| | Looks for | Result |
|---|---|---|
| **AI credit** | `Co-authored-by` lines, "Generated with" footers and commits made as Claude, Copilot, Codex, Cursor and others. Saying "Fix Claude parser" is fine | Stops the push in your own repos, warns in other people's |
| **File paths** | Home folder paths with **your real username**. Examples such as `C:\Users\alex` are ignored | Stops the push |
| **File names** | Files and folders with your real username in their name. Usernames of three letters or fewer, and common ones such as `admin`, are left out here | Warns |
| **Private files** | Files that are rarely meant to be shared: `.env` (not `.env.example`), private keys such as `id_rsa`, and the personal settings, sign-ins and chats that AI assistants save. `CLAUDE.md` and `AGENTS.md` are fine | Warns |
| **Email** | Commits that use an address you listed as personal, and files, commit messages and tag messages with that address inside. Licences, author lists, package details, lock files and your own `Signed-off-by` line may contain it | Warns |
| **Photos** | The location, in JPEG, PNG, WebP, TIFF and HEIC. Also a saved name or camera serial number | Stops for a location, warns for the rest |
| **Word, Excel, PowerPoint** | Tracked changes, comments, hidden text, your username in a path, and locations in pictures inside. Also author names, hidden sheets or slides, and speaker notes | Stops for the first group, warns for the second |
| **PDFs** | Comments, redaction marks that were never applied, your username in a path, and locations in pictures inside. Also author names and attached files | Stops for the first group, warns for the second |
| **Secrets** | Keys and tokens in files, commit messages and tag messages, found by [gitleaks](https://github.com/gitleaks/gitleaks) if you have it installed | Stops the push |

It looks at every new commit, so something you added and then deleted is still caught. It also reads
UTF-16 files, which Windows PowerShell often writes and Git shows only as "Binary files differ".

A commit message is checked when you commit, and again when you push, together with the messages of new
annotated tags. If gitleaks is missing or takes longer than three seconds, the commit goes ahead quietly and
the push says what was not checked.

## Install

Download the file for Windows, Mac or Linux from the [latest release](https://github.com/MaxMil45/LastLook/releases/latest),
unpack it, and put `lastlook` in a folder that is on your `PATH`. It is not signed, so Windows and Mac may warn
you the first time. `checksums.txt` lets you check the file you got.

Or, with [Rust](https://rustup.rs) installed:

```sh
cargo install --git https://github.com/MaxMil45/LastLook
```

See which projects it would cover. This changes nothing:

```sh
lastlook setup ~/code
```

Then turn it on, with your GitHub username so that it knows which repos are yours:

```sh
lastlook setup ~/code --account your-name --new-projects --yes
```

Setup ends with a list of what is checked on this computer now, what is not, and how to turn that on.

If Git puts your personal email in your commits, add `--private-email` to use the private address GitHub
gives you instead. This changes new commits only.

Not sure everything is in place? This says what is missing and how to fix it, and changes nothing:

```sh
lastlook doctor ~/code
```

`--new-projects` also covers projects you create or clone later. Hooks you already have keep working.
If a project keeps its hooks in its own folder, as Husky does, LastLook leaves it alone and tells you
which line to add.

## Check a file before you send it

```sh
lastlook right-click
```

This adds LastLook to the right-click menu in Windows, under **Send to**. You can also run
`lastlook file report.docx`, or give it a whole folder.

`lastlook clean photo.jpg` makes a copy without the location, name and camera number. The picture keeps
its quality and the original is not changed. It works for JPEG, PNG and WebP.

## Check what is already on GitHub

```sh
lastlook github
```

This checks the whole history of every repo you own, private ones too: all branches, tags and pull
requests, including anything added once and deleted later. It needs
[GitHub's own tool](https://cli.github.com), signed in, and gitleaks to find keys and tokens. Name one
repo with `lastlook github account/repo`. Add `--secrets` to look for keys and tokens only, or `--list` for
every detail. It only reads, and deletes its temporary copies afterwards.

If it finds a real key, replace the key where it was issued first. Deleting it from GitHub is not enough,
because others may already have a copy.

## Other commands

| | |
|---|---|
| `lastlook check` | Check commits you have not pushed yet |
| `lastlook check --all` | Check the whole history, including what is already published |
| `lastlook check --list` | Show every problem, even when there are many of the same kind |
| `lastlook text pr.md` | Check a pull request description before you post it, also for keys and tokens |
| `lastlook claude` | Preview turning on Claude Code checks for `gh` commands and GitHub MCP PR/issue/comment/review/gist/file/merge tools, and T3 Code's pull request and issue tools (off by default; add `--yes` to enable, `--remove --yes` to turn off) |
| `lastlook install`, `lastlook uninstall` | Turn it on or off for one project |

### Checking Claude Code hooks

Run `lastlook doctor` or `lastlook setup <folder> --yes` from the directory where you
start Claude Code. The Claude line describes that directory, even when you list other
folders for Git checks. LastLook reads the user settings, then `.claude/settings.json`
and `.claude/settings.local.json`. The last explicit `disableAllHooks` wins, including
`false`. If a file disables hooks, review that setting in the named file.

On Windows both project files come from the starting directory. On macOS and Linux,
Claude Code also reads the main checkout's local file last, including in subfolders
and linked worktrees, subject to [the home and ownership exceptions](https://code.claude.com/docs/en/settings#where-claude-code-keeps-the-local-file-in-a-git-repository).

In a project an installed hook can still show as unknown. LastLook cannot verify
managed settings or command-line overrides. If a file is unreadable or invalid,
fix it first. Check `/status` and `/hooks` in Claude Code to confirm the session's
settings and hooks. Neither command edits Claude settings.

### Updating Claude Code checks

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

### Secrets in Claude Code

With [gitleaks](https://github.com/gitleaks/gitleaks#stdin) installed, the Claude Code hook checks
the text it can read, including titles, comments, commit messages and GitHub MCP file contents.
It sends them through one local pipe per tool call. It saves no copy and reports the rule and
location without showing the key. If gitleaks is missing, fails or takes longer than three seconds,
the hook says secrets were not checked. Other checks still apply.

For a matching checkout, the hook uses its gitleaks settings. For MCP files it also uses the original
path and line for `lastlook allow` and `.gitleaksignore` exceptions, and honours path allowlists.
Gitleaks sees one stream without filenames, so rules that require a filename to detect a key or
combine path and content conditions can differ from a push. Calls targeting a different repo or
several checkouts use no checkout-specific exceptions.

## When a project wants AI help credited

Some projects, employers and courses require you to say when AI helped. LastLook is not for hiding that.
Put the project's rule in `.lastlook.toml`, and it wins over your own settings:

```toml
ai_credit = "require" # or "allow", or "forbid"
```

With `require`, credits are welcome and you get a reminder when none of the new commits has one.

## What it cannot do

- It never says a push is safe, only what it checked and what it found.
- `git push --no-verify` skips it.
- `lastlook github` leaves out forks, unless you name them, and does not see issues, gists, wikis, releases
  or Actions logs.
- It does not see anything you write on GitHub itself, such as pull request descriptions, web edits and
  squash merges. Use `lastlook text` for descriptions, or `lastlook claude` to check `gh` publishing
  commands and GitHub MCP PR, issue, comment, review, file-push/delete (`create_or_update_file`,
  `push_files`, `delete_file`) and merge (`merge_pull_request`, `enable_pull_request_auto_merge`)
  tools from Claude Code before they run (it cannot expand shell variables, command substitutions,
  `xargs` arguments, PowerShell splatting or scripts that call `gh`, and says so when it sees them,
  unless the unknown part can only be the end of a name or address, as in `gh api "repos/me/app/pulls/$N"`;
  encoded file contents and content over 10 MB, or hook inputs over 16 MB, are reported as not
  checked). Gist writes and the smaller issue and review edits are covered too. Reading tools stay quiet.
- It cannot look inside videos, older `.doc` files or files with a password. In a push it searches them
  only for your username, and skips files over 10 MB. The report says so.
- In a PDF, it cannot tell that a black box covers text that is still there, or read words in a scanned
  page. Earlier versions saved inside the file are only searched for your username, and only where they are
  not compressed. It does not open attached files, but tells you they are there.
- Secrets are not looked for inside photos, PDFs and Office files.

## What comes next

See the [roadmap](ROADMAP.md).

## How well it works on our test set

We wrote 163 made-up cases: 92 that should stop or warn, and 71 that should stay quiet. With gitleaks
installed, LastLook gave the right finding in **91 of 92**, and **0 false alarms in 71**.

The one it missed: `Co-authored-by: Gemini <noreply@google.com>`. Gemini is also a person's name, so
LastLook wants more proof, such as "Gemini CLI".

These are our own examples, so this is not a promise about real use. Not covered yet: photos straight
from a real phone, files attached with `gh release`, and the tools that let an AI assistant use GitHub
directly. Run it yourself (without gitleaks, the 21 cases about keys say `not tested here`):

```sh
cargo test --test labelled -- --nocapture
```

## Similar tools

- [Push Guard](https://github.com/Dragon-Lady/push-guard) also stops pushes that contain secrets or your
  real username, and it checks for dependency attacks, which LastLook does not. Its documentation says it
  does not decode binary files or UTF-16. That is where LastLook puts its effort, along with AI credit and
  commit emails.
- [exif-stripper](https://github.com/stefmolin/exif-stripper) removes photo details before a commit.
- [DocFence](https://github.com/SybilGambleyyu/docfence) checks Word files against a policy.
- [Commit Check](https://github.com/commit-check/commit-check) can enforce rules about AI credit.
- [gitleaks](https://github.com/gitleaks/gitleaks) finds secrets, and LastLook uses it for that.

## Licence

[MIT](LICENSE)
