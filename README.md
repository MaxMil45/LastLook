# LastLook

**Checks what you are about to push for things you did not mean to share.**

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

Checked: AI credit, file paths, email, secrets.
```

It runs by itself each time you `git push`. Nothing leaves your computer.

## What it looks for

| | Looks for | Result |
|---|---|---|
| **AI credit** | `Co-authored-by` lines, "Generated with" footers and commits made as Claude, Copilot, Codex, Cursor and others. Saying "Fix Claude parser" is fine | Stops the push in your own repos, warns in other people's |
| **File paths** | Home folder paths with **your real username**. Examples such as `C:\Users\alex` are ignored | Stops the push |
| **Email** | Commits that use an address you listed as personal | Warns |
| **Secrets** | Keys and tokens, found by [gitleaks](https://github.com/gitleaks/gitleaks) if you have it installed | Stops the push |

It looks at every new commit, so something you added and then deleted is still caught. It also reads
UTF-16 files, which Windows PowerShell often writes and Git shows only as "Binary files differ".

## Install

There is no download yet. With [Rust](https://rustup.rs) installed:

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

`--new-projects` also covers projects you create or clone later. Hooks you already have keep working.
If a project keeps its hooks in its own folder, as Husky does, LastLook leaves it alone and tells you
which line to add.

## Other commands

| | |
|---|---|
| `lastlook check` | Check commits you have not pushed yet |
| `lastlook check --all` | Check the whole history, including what is already published |
| `lastlook text pr.md` | Check a pull request description before you post it |
| `lastlook install`, `lastlook uninstall` | Turn it on or off for one project |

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
- It does not see anything you write on GitHub itself, such as pull request descriptions, web edits and
  squash merges. Use `lastlook text` for descriptions.
- In binary files it looks only for your username. Files over 10 MB are skipped. The report says so.
- Photo locations and hidden text in Word files are planned, but not checked yet.

## Similar tools

- [Push Guard](https://github.com/Dragon-Lady/push-guard) also stops pushes that contain secrets or your
  real username, and it checks for dependency attacks, which LastLook does not. Its documentation says it
  does not read UTF-16 files, and personal matches cannot be allowed. LastLook reads UTF-16 and binary
  files, looks for your username only in folder paths, and checks AI credit and commit emails.
- [Commit Check](https://github.com/commit-check/commit-check) can enforce rules about AI credit.
- [gitleaks](https://github.com/gitleaks/gitleaks) finds secrets, and LastLook uses it for that.

## Licence

[MIT](LICENSE)
