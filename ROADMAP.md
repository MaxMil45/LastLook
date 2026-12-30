# 🗺️ Roadmap

What comes next, in order. Each version should be small enough to finish and useful on its own.

| | Version | What it gives you |
|:-:|---|---|
| ✅ | [**0.3**](https://github.com/MaxMil45/LastLook/pulls?q=is%3Amerged) | Looks inside PDFs, checks what is already on GitHub |
| ✅ | [**0.4**](#-04-easier-to-live-with) | Reports short enough to act on |
| ✅ | [**0.5**](#-05-checks-you-can-trust) | Setup that says what is really on, and measured accuracy |
| ⏳ | [**0.6**](#-06-secrets-where-nobody-looks) | Keys found inside documents |
| ⏳ | [**0.7**](#-07-everything-a-phone-makes) | Videos, and cleaning iPhone photos and Office files |
| ⏳ | [**0.8**](#-08-what-is-written-on-github-itself) | Pull requests, issues, comments and gists |
| 🏁 | [**1.0**](#-10-ready-for-anyone) | Signed, and easy to install |

✅ done · 🔨 being built · ⏳ planned · 🏁 the goal

> [!NOTE]
> The order can change when real use shows that something else matters more.

---

## ✅ 0.4 Easier to live with

Running 0.3 on 34 real repos found over 300 problems, mostly the same username again and again. The few
that mattered were hard to pick out.

- [x] **Group repeats.** Show "your username in a path, 209 times in 12 files" as one entry, with a way
      to list them all.
- [x] **A summary for `lastlook github`.** End with one line per repo, worst first.
- [x] **`lastlook github --secrets`.** Look for keys and tokens only.
- [x] **Fix a personal email.** When Git is set to publish one, `lastlook setup` offers to use the private
      address GitHub gives you instead.
- [x] **Setup says what is on.** It ends with the checks that are active or missing, and how to turn each one on.
- [x] **`lastlook doctor`.** Say what is missing: gitleaks, `gh`, settings, or projects that are not
      covered.

> [!TIP]
> **Done when** a scan of every repo fits on one screen, and a new user can set everything up without the README.

---

## ✅ 0.5 Checks you can trust

A check that is quietly off is worse than none.

- [x] `lastlook doctor` and `lastlook setup` read back which checks are really on in this project.
- [x] A labelled test set that measures what is caught and what is a false alarm.
- [x] Credit lines from more AI tools, without catching people who share a name with one.
- [x] `lastlook --version` says which build you are running.

> [!TIP]
> **Done when** 0.5.0 is released.

---

## ⏳ 0.6 Secrets where nobody looks

Today gitleaks reads only what Git shows as text, so a key in a Word file goes through.

- [ ] Look for secrets in the text of Office files, PDFs and UTF-16 files.
- [x] Look for secrets in commit messages, tag messages and `lastlook text`.
- [ ] Look for secrets in `lastlook file`, not only in commits.
- [ ] Read compressed earlier versions that are still saved inside a PDF.

> [!TIP]
> **Done when** the same made-up key is found in a `.txt`, `.docx`, `.xlsx`, `.pptx`, `.pdf` and UTF-16 file, both in
> a push and with `lastlook file`.

---

## ⏳ 0.7 Everything a phone makes

- [ ] Find the location in MP4 and MOV videos, without reading the whole file into memory.
- [ ] Clean HEIC photos, and try it on photos from real phones.
- [ ] `lastlook clean` for the author name and other details in Office files. Comments and tracked changes
      stay for a person to decide.

> [!TIP]
> **Done when** a photo and a video straight from an iPhone and an Android phone are both caught and cleaned, or the
> report says plainly that they cannot be cleaned.

---

## ⏳ 0.8 What is written on GitHub itself

- [ ] Check pull request descriptions, issues, comments and release notes with `lastlook github`.
- [ ] Check gists and wikis.
- [ ] A GitHub Action, to catch web edits and pushes made with `--no-verify`. It cannot know your username
      unless you tell it, and saying it in a public file would give it away, so it needs a GitHub secret.

---

## 🏁 1.0 Ready for anyone

- [ ] Signed downloads, so Windows and Mac do not warn. This costs money each year, so it is a decision first.
- [ ] Install with `winget` and Homebrew.
- [ ] The right-click menu on Mac.
- [ ] A promise that settings and commands will keep working in later versions.

---

## 💭 Maybe

These need a small experiment before they earn a place above.

- Text that is still there under a black box in a PDF. Very useful, but a table with dark cells must not
  cause a false alarm.
- Faces, screens and addresses in pictures. This needs a large model, and would be wrong often.
- Older `.doc`, `.xls` and `.ppt` files.

---

## 🚫 Not planned

- Sending your files, or anything about them, anywhere.
- Saying that something is safe. LastLook says only what it checked and what it found.
- Helping to hide AI use where a project asks for it to be credited.
- Rewriting published history for you. It affects everyone who uses the repo.

## Readiness review · 30 December 2026

**8.5/10** across core usefulness (3/3), reliability evidence (2.5/3), ease of use (1.5/2) and release readiness (1.5/2).

The push hook and file checks cover unusually easy-to-miss disclosures. The planned 0.6 work needs consistent results across both entry points.

- [ ] For 0.6, build paired positive and clean fixtures for Office text, PDF revisions and UTF-16. Use invented markers and include truncated and size-limited examples.
- [ ] Run each fixture through `lastlook file` and a temporary Git push. Compare finding types and explicit skip reasons, check that no marker is printed verbatim and keep clean controls free of warnings.

## What would earn 10/10

A person can understand what was inspected, what was skipped and how to resolve a finding without exposing the underlying value.

- [ ] **Core usefulness (3 points)** — Share extraction and redaction rules across the two entry points. Preserve their different policy decisions while giving the same file the same finding category and location.
- [ ] **Reliability evidence (3 points)** — Extend the paired fixtures with an empty document, malformed container and an over-budget input. Assert bounded processing, explicit incomplete results and no raw test marker in logs or reports.
- [ ] **Ease of use (2 points)** — Test a first-time user resolving a finding on a disposable copy. Explain skips separately from clean scans and verify a second scan reports the expected change.
- [ ] **Release readiness (2 points)** — Exercise install, upgrade and removal on Windows, macOS and Linux in temporary repositories. Verify existing hooks survive. Record platform limitations, checksums and the signing decision before distribution.

Reassess from 8.5/10 against the four categories above. Keep credit for existing evidence. For each completed check, record the build, environment, expected and observed result, and a link to the test or anonymised notes. Reserve full marks for demonstrated results with no unresolved critical failures in the supported workflow.

## Critical review · 30 December 2026

File scans and push scans now share Office text and UTF-16 files with a byte order mark; compressed historical PDF revisions remain open under 0.6.

- **ADD (`partial`):** Build a **pre-publication check** on `lastlook github` listing plainly what was checked and what was skipped (never calling a repo "safe").
- **CUT:** Defer/spin out 0.7 video GPS and HEIC photo cleaning (keep Office metadata cleaning) and defer 0.8 GitHub PR/comment/gist/wiki scraping plus the "Maybe" list until 0.6 container parity is done.
- **Real-world run:** Test install, upgrade, and removal in temporary repos on Windows, macOS, and Linux confirming existing Git hooks survive.
