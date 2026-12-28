//! Recognises AI tools being credited in commits. Ordinary mentions of a tool are not credits.

use regex::Regex;
use std::sync::LazyLock;

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("built-in pattern")
}

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?ix)^(?:
        (?:noreply|claude|claude-code)@anthropic\.com
      | (?:noreply|codex)@openai\.com
      | cursoragent@cursor\.com
      | amp@ampcode\.com
      | noreply@opencode\.ai
      | junie@jetbrains\.com
      | copilot@github\.com
      | cascade@windsurf\.ai
      | noreply@windsurf\.com
      | noreply@kiro\.dev
      | kiro@amazon\.com
      | 244629292\+kiro-agent@users\.noreply\.github\.com
      | (?:\d+\+)?copilot(?:-swe-agent)?(?:\[bot\])?@users\.noreply\.github\.com
      | (?:\d+\+)?(?:claude|cursor|devin-ai-integration|gemini-code-assist|google-labs-jules|windsurf-bot|chatgpt-codex-connector)\[bot\]@users\.noreply\.github\.com
    )$")
});

// Bare first names such as Claude or Devin also belong to people, so they need more evidence.
static NAME: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?ix)^(?:
        claude[\ -](?:code|opus|sonnet|haiku|fable|\d).*
      | (?:github\ )?copilot(?:\W.*)?
      | cursor(?:\ agent)?
      | (?:openai\ )?codex(?:\W.*)?
      | chatgpt.*
      | gpt-\d.*
      | gemini\ (?:cli|code\ assist|pro|flash|neon|\d).*
      | aider(?:\ \(.*\))?
      | devin\ ai.*
    )$")
});

static TRAILER: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)^ {0,3}(?:co-?authored|assisted|generated)-by:\s*(.+?)\s*$"));

// People sign off and review too, so here only an address that belongs to a tool counts.
static SIGNED: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)^ {0,3}(?:signed-off|reviewed)-by:\s*(.+?)\s*$"));

static PERSON: LazyLock<Regex> = LazyLock::new(|| re(r"^(.*?)\s*<([^<>]*)>$"));

// "Assisted-by: Claude:claude-opus-5 sparse", the tool and model form the Linux kernel asks for.
static AGENT: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)^(?:claude|codex|copilot|cursor|gemini|aider|amp|opencode|junie):[a-z0-9]\S*(?:\s.*)?$",
    )
});

// A whole line such as "Generated with [Claude Code](https://...)", not a sentence that starts so.
static FOOTER: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?ix)^\W*
        (?:this\ (?:pr|pull\ request|commit|change|code|patch)\ (?:was|is)\ (?:\w+ly\ )?)?
        (?:generated|created|written|made|built|co-?authored)\ (?:with|by|using)\ \W*
        (?:claude(?:\ code)?(?:\ (?:opus|sonnet|haiku|fable))?(?:\ \d+(?:\.\d+)*)?
          |(?:openai\ )?codex|cursor|(?:github\ )?copilot|chatgpt|gemini(?:\ cli)?|aider|opencode
          |amp(?:\]?\(https?://(?:www\.)?ampcode\.com)
        )
        \]?(?:\s*\(?<?https?://\S*)?\W*$")
});

static SESSION: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?ix)^(?:claude-[a-z-]+:\s*https?://(?:[a-z0-9-]+\.)*claude\.(?:ai|com)/
        |amp-thread-id:\s*https?://(?:www\.)?ampcode\.com/)",
    )
});

// Lines that Jules and Cursor's Bugbot add to a pull request. The link proves who wrote them.
static PULL_REQUEST: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?ix)^\W*(?:
        pr\ created\ automatically\ by\ jules\ for\ task\ \W*\d+\W*https?://jules\.google\.com/
      | (?:<sup>)?reviewed\ by\ \[cursor\ bugbot\]\(https?://(?:www\.)?cursor\.com/
    )")
});

fn label(text: &str) -> &'static str {
    let text = text.to_lowercase();
    for (needle, name) in [
        ("claude", "Claude"),
        ("anthropic", "Claude"),
        ("copilot", "Copilot"),
        ("codex", "Codex"),
        ("cursor", "Cursor"),
        ("chatgpt", "ChatGPT"),
        ("gemini", "Gemini"),
        ("ampcode", "Amp"),
        ("opencode", "opencode"),
        ("junie", "Junie"),
        ("windsurf", "Windsurf"),
        ("kiro", "Kiro"),
        ("jules", "Jules"),
    ] {
        if text.contains(needle) {
            return name;
        }
    }
    "An AI tool"
}

/// The tool behind a commit's author or committer, if it is one.
pub fn identity(name: &str, email: &str) -> Option<&'static str> {
    // Google's shared address sends other mail too, so it counts only with the bare name.
    let gemini = name.trim().eq_ignore_ascii_case("gemini")
        && email.trim().eq_ignore_ascii_case("noreply@google.com");
    (gemini || EMAIL.is_match(email.trim()) || NAME.is_match(name.trim()))
        .then(|| label(&format!("{name} {email}")))
}

/// The tool credited by one line of a commit message or pull request, if any.
pub fn in_line(line: &str) -> Option<&'static str> {
    let line = line.trim_end();
    if let Some(found) = TRAILER.captures(line) {
        let value = &found[1];
        return match PERSON.captures(value) {
            Some(person) => identity(&person[1], &person[2]),
            None => {
                let tool = NAME.is_match(value)
                    || AGENT.is_match(value)
                    || value.eq_ignore_ascii_case("claude");
                tool.then(|| label(value))
            }
        };
    }
    if let Some(found) = SIGNED.captures(line) {
        let person = PERSON.captures(&found[1])?;
        return EMAIL
            .is_match(person[2].trim())
            .then(|| label(&format!("{} {}", &person[1], &person[2])));
    }
    (FOOTER.is_match(line) || SESSION.is_match(line) || PULL_REQUEST.is_match(line))
        .then(|| label(line))
}

#[cfg(test)]
mod tests {
    use super::in_line;

    #[test]
    fn finds_credits() {
        for line in [
            "Co-authored-by: Claude <noreply@anthropic.com>",
            "Co-Authored-By: Claude Opus 5.6 (1M context) <noreply@anthropic.com>",
            "co-authored-by: Copilot <198982749+Copilot@users.noreply.github.com>",
            "Co-authored-by: Cursor <cursoragent@cursor.com>",
            "Assisted-by: Claude",
            "Generated with [Claude Code](https://claude.com/claude-code)",
            "\u{1F916} Generated with [Claude Code](https://claude.com/claude-code)",
            "Generated with Codex",
            "Claude-Session: https://claude.ai/code/session_1",
            "Co-authored-by: Amp <amp@ampcode.com>",
            "Amp-Thread-ID: https://ampcode.com/threads/T-1",
            "Generated with [Amp](https://ampcode.com)",
            "Co-authored-by: opencode <noreply@opencode.ai>",
            "Generated with [opencode](https://opencode.ai)",
            "Co-authored-by: Junie <junie@jetbrains.com>",
            "Co-authored-by: Gemini <noreply@google.com>",
            "Signed-off-by: Claude <noreply@anthropic.com>",
            "Reviewed-by: Claude <noreply@anthropic.com>",
            "Generated with Claude Opus 5.6",
            "Assisted-by: Claude:claude-opus-5-6",
            "Assisted-by: Gemini:gemini-4-pro coccinelle sparse",
            "Written by Claude Opus",
            "This PR was generated with Claude Code",
            "This pull request was partially written using ChatGPT.",
            "Co-authored-by: Windsurf Cascade <cascade@windsurf.ai>",
            "Co-Authored-By: Windsurf Cascade <noreply@windsurf.com>",
            "Co-authored-by: windsurf-bot[bot] <189301087+windsurf-bot[bot]@users.noreply.github.com>",
            "Co-Authored-By: Kiro <noreply@kiro.dev>",
            "Co-authored-by: Kiro (Amazon) <kiro@amazon.com>",
            "Co-authored-by: Kiro Agent <244629292+kiro-agent@users.noreply.github.com>",
            "*PR created automatically by Jules for task [123](https://jules.google.com/task/123) started by @someone*",
            "> <sup>Reviewed by [Cursor Bugbot](https://cursor.com/bugbot) for commit 0123abc. Configure [here](https://www.cursor.com/dashboard/bugbot).</sup>",
        ] {
            assert!(in_line(line).is_some(), "missed: {line}");
        }
    }

    #[test]
    fn leaves_people_and_ordinary_mentions_alone() {
        for line in [
            "Fix Claude parser",
            "Stop adding Co-authored-by: Claude to commits",
            "Co-authored-by: Claude Monet <claude@example.com>",
            "Co-authored-by: Devin Smith <devin@example.com>",
            "Co-authored-by: Gemini Rossi <g@example.com>",
            "Generated with Claude fixtures from the old suite",
            "Generated by the build script",
            "Signed-off-by: Claude Monet <claude@example.com>",
            "Signed-off-by: Cursor Jones <cj@example.com>",
            "Reviewed-by: Copilot fan <fan@example.com>",
            "Co-authored-by: Gemini <gemini@example.com>",
            "Co-authored-by: Someone Else <noreply@google.com>",
            "Co-authored-by: Junie Park <junie@example.com>",
            "Written by Claude Monet",
            "Generated with amp",
            "Assisted-by: Claude: my neighbour",
            "Assisted-by: Claude Monet",
            "Made with Amp modelling tools",
            "This PR was written by Claude Monet and me",
            "This PR was generated with Claude Code fixtures",
            "This change was made using cursor keys",
            "Co-authored-by: Kiro Tanaka <kiro@example.com>",
            "Co-authored-by: Jules Verne <jules@example.com>",
            "PR created automatically by Jules for the summer team",
            "Turn off Cursor Bugbot for draft pull requests",
            "Reviewed by [Jules](https://example.com/jules)",
            "    Co-authored-by: Claude <noreply@anthropic.com>",
        ] {
            assert!(in_line(line).is_none(), "false alarm: {line}");
        }
    }
}
