# LastLook

**Finds what you did not mean to share, including what a normal diff cannot show you.**

A photo's location. A comment left in a Word file. Your real username inside a file Git calls "binary".
Claude added as a co-author. LastLook checks for these before every push, and in any file you
right-click.

![A git push stopped by LastLook. It found the author's username in docs/setup.md, the location inside beach.jpg and a commit that credits Claude, then lists how to fix each one.](docs/push-stopped.png)

It runs by itself each time you `git push`, on Windows, Mac and Linux. It is free, and your files are never
sent anywhere. The picture is real output from a made-up project. [Website](https://lastlook-git.vercel.app).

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
annotated tags. If gitleaks is missing or takes longer than 15 seconds, the commit goes ahead
quietly and the push says what was not checked.

## Install

Download the file for Windows, Mac or Linux from the [latest release](https://github.com/MaxMil45/LastLook/releases/latest),
unpack it, and put `lastlook` in a folder that is on your `PATH`. It is not signed, so Windows and Mac may warn
you the first time. `checksums.txt` lets you check the file you got. The [changelog](CHANGELOG.md) lists what is new
in each version.

Or, with [Rust](https://rustup.rs) installed:

```sh
cargo install --git https://github.com/MaxMil45/LastLook
```

Try it on any photo, document or folder first. This needs no setup and changes nothing:

```sh
lastlook file holiday.jpg
```

To check every push, see which projects it would cover. This changes nothing either:

```sh
lastlook setup ~/code
```

Then turn it on, with your GitHub username so that it knows which repos are yours:

```sh
lastlook setup ~/code --account your-name --new-projects --yes
```

Setup ends with a list of what is checked on this computer now, what is not, and how to turn
that on.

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

The checks for Claude Code have [their own page](docs/claude-code.md): what they cover, how to update them and
how to see whether they are on.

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
- `lastlook file` checks text, including UTF-16 with a byte order mark, using local
  gitleaks. It reports skipped files beyond a 16 MiB decoded text budget per invocation.
- File scans and normal pushes also check readable Office XML text and extracted
  PDF page text, with a separate 16 MiB limit across extracted content. On pushes,
  UTF-16 files with a byte order mark share that budget. Line numbers for
  extracted text refer to the scan input. Adjacent Office text runs are joined within a paragraph.
  Images and older PDF revisions can still hide secrets.

## How well it works on our test set

We wrote 173 made-up cases: 98 that should stop or warn, and 75 that should stay quiet. With gitleaks
installed, LastLook gives the right finding in **98 of 98**, and **0 false alarms in 75**.

These are our own examples, and some were added along with the fix for them, so this is not a promise
about real use. Not covered yet: photos straight
from a real phone, files attached with `gh release`, and the tools that let an AI assistant use GitHub
directly. Run it yourself (without gitleaks, the 21 cases about keys say `not tested here`):

```sh
cargo test --test labelled -- --nocapture
```

See the [roadmap](ROADMAP.md) for what comes next.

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
