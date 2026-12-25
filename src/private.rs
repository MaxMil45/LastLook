//! Knows files that are rarely meant to be shared, by their name. Every name comes from the official
//! documentation or source code of the tool that makes the file.

const KEY: &str = "Private key file";
const SETTINGS: &str = "Personal AI assistant settings";
const LOGIN: &str = "AI assistant sign-in";
const CHAT: &str = "AI assistant chat history";

/// The end of a path, in lower case.
const FILES: &[(&str, &str)] = &[
    // OpenSSH: https://man.openbsd.org/ssh-keygen.1, and id_dsa from its older versions.
    ("id_rsa", KEY),
    ("id_dsa", KEY),
    ("id_ecdsa", KEY),
    ("id_ecdsa_sk", KEY),
    ("id_ecdsa384_sk", KEY),
    ("id_ed25519", KEY),
    ("id_ed25519_sk", KEY),
    ("id_mldsa44_ed25519", KEY),
    ("id_mldsa87_p384", KEY),
    // Claude Code: https://code.claude.com/docs/en/claude-directory
    (".claude/settings.local.json", SETTINGS),
    ("claude.local.md", SETTINGS),
    (".claude/.credentials.json", LOGIN),
    (".claude/history.jsonl", CHAT),
    // Codex: https://developers.openai.com/codex/auth and /codex/config-advanced
    (".codex/auth.json", LOGIN),
    (".codex/history.jsonl", CHAT),
    // GitHub Copilot: https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference
    (".github/copilot/settings.local.json", SETTINGS),
    (".copilot/config.json", LOGIN),
    (".copilot/session-store.db", CHAT),
    // Gemini CLI: packages/core/src/config/storage.ts in google-gemini/gemini-cli
    (".gemini/oauth_creds.json", LOGIN),
    (".gemini/mcp-oauth-tokens.json", LOGIN),
    // Cursor: https://cursor.com/docs/sdk/typescript
    (".cursor/sdk/auth.json", LOGIN),
    // Aider: https://aider.chat/docs/config/options.html
    (".aider.chat.history.md", CHAT),
    (".aider.input.history", CHAT),
    (".aider.llm.history", CHAT),
    // OpenCode: https://opencode.ai/docs/troubleshooting
    ("opencode/opencode.db", CHAT),
];

/// Everything in these folders counts once. The sources are the same as above, except for the
/// sessions of Codex: codex-rs/rollout/src/lib.rs in openai/codex.
const FOLDERS: &[(&str, &str)] = &[
    (".claude/projects", CHAT),
    (".codex/sessions", CHAT),
    (".codex/archived_sessions", CHAT),
    (".copilot/session-state", CHAT),
    (".copilot/command-history-state", CHAT),
    (".copilot/mcp-oauth-config", LOGIN),
    (".copilot/mcp-secrets", LOGIN),
    (".gemini/tmp", CHAT),
];

/// What the file is, and the part of its path that says so. `file` uses `/` between its parts.
pub fn find(file: &str) -> Option<(&'static str, &str)> {
    // Only ASCII letters change, so positions stay the same.
    let lower = file.to_ascii_lowercase();
    let starts_part = |at: usize| at == 0 || lower.as_bytes()[at - 1] == b'/';
    for (folder, what) in FOLDERS {
        let found = lower.match_indices(&format!("{folder}/")).next();
        if let Some((at, _)) = found.filter(|(at, _)| starts_part(*at)) {
            return Some((what, &file[..at + folder.len()]));
        }
    }
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if is_env(name) {
        return Some((".env file", file));
    }
    // PuTTY: https://the.earth.li/~sgtatham/putty/latest/htmldoc/Chapter8.html
    if name.ends_with(".ppk") {
        return Some((KEY, file));
    }
    let whole = |end: &str| lower.ends_with(end) && starts_part(lower.len() - end.len());
    let (_, what) = FILES.iter().find(|(end, _)| whole(end))?;
    Some((what, file))
}

/// `.env` and copies such as `.env.production`, as in GitHub's own .gitignore for Node. Examples
/// without real values are fine, and Next.js asks for `.env.test` to be shared.
fn is_env(name: &str) -> bool {
    const FINE: [&str; 7] = [
        "example", "sample", "template", "dist", "defaults", "schema", "test",
    ];
    let Some(rest) = name.strip_prefix(".env") else {
        return false;
    };
    match rest.strip_prefix('.') {
        Some(kind) => kind.ends_with("local") || !kind.split('.').any(|part| FINE.contains(&part)),
        None => rest.is_empty(),
    }
}
