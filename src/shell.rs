//! Lightweight, non-executing shell tokenizer for Bash and PowerShell commands.
//!
//! Splits a command string into simple commands, unquotes static string literals,
//! reads inline here-documents and PowerShell here-strings, and marks any shell
//! variable or command substitution as dynamic instead of expanding or running it.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shell {
    Bash,
    PowerShell,
}

#[derive(Clone, Debug)]
pub struct Word {
    /// Static text recovered without executing or expanding anything.
    pub text: String,
    /// Byte offset in `text` of the first unexpanded variable or command substitution.
    pub dynamic_from: Option<usize>,
    /// True if any part of the word was quoted or escaped.
    pub quoted: bool,
}

impl Word {
    fn new() -> Self {
        Self {
            text: String::new(),
            dynamic_from: None,
            quoted: false,
        }
    }

    pub fn is_dynamic(&self) -> bool {
        self.dynamic_from.is_some()
    }

    pub fn is_dynamic_at_or_before(&self, offset: usize) -> bool {
        self.dynamic_from.is_some_and(|at| at <= offset)
    }

    fn mark_dynamic(&mut self) {
        if self.dynamic_from.is_none() {
            self.dynamic_from = Some(self.text.len());
        }
    }
}

#[derive(Clone, Debug)]
pub enum Input {
    Text {
        text: String,
        dynamic: bool,
        label: &'static str,
    },
    File {
        path: String,
        dynamic: bool,
    },
    PipeCommand,
}

#[derive(Clone, Debug)]
pub struct Command {
    pub words: Vec<Word>,
    pub stdin: Option<Input>,
    piped_from_prev: bool,
}

impl Command {
    fn new(piped_from_prev: bool) -> Self {
        Self {
            words: Vec::new(),
            stdin: None,
            piped_from_prev,
        }
    }
}

pub fn parse(shell: Shell, src: &str) -> Vec<Command> {
    let mut commands = match shell {
        Shell::Bash => parse_bash(src),
        Shell::PowerShell => parse_powershell(src),
    };
    connect_pipes(shell, &mut commands);
    commands
}

/// Propagates statically readable piped inputs (`cat <<'EOF' | gh ...`, `@'...'@ | gh ...`,
/// `echo ... | gh ...`) and marks unreadable pipes as `Input::PipeCommand`.
fn connect_pipes(shell: Shell, commands: &mut [Command]) {
    for idx in 1..commands.len() {
        if !commands[idx].piped_from_prev || commands[idx].stdin.is_some() {
            continue;
        }
        let piped = {
            let prev = &commands[idx - 1];
            match shell {
                Shell::Bash => bash_pipe_source(prev),
                Shell::PowerShell => powershell_pipe_source(prev),
            }
        };
        commands[idx].stdin = Some(piped);
    }
}

fn bash_pipe_source(prev: &Command) -> Input {
    let Some(first) = prev.words.first() else {
        return Input::PipeCommand;
    };
    if first.is_dynamic() {
        return Input::PipeCommand;
    }
    if first.text == "cat"
        && prev.words.len() == 1
        && let Some(input) = &prev.stdin
    {
        return input.clone();
    }
    if first.text == "echo" && prev.words.len() >= 2 && !prev.words[1].text.starts_with('-') {
        let dynamic = prev.words[1..].iter().any(Word::is_dynamic);
        let text = prev.words[1..]
            .iter()
            .map(|w| w.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        return Input::Text {
            text,
            dynamic,
            label: "piped echo",
        };
    }
    Input::PipeCommand
}

fn powershell_pipe_source(prev: &Command) -> Input {
    if prev.words.len() == 1 && prev.words[0].quoted {
        return Input::Text {
            text: prev.words[0].text.clone(),
            dynamic: prev.words[0].is_dynamic(),
            label: "here-string",
        };
    }
    if let Some(first) = prev.words.first()
        && !first.is_dynamic()
        && (first.text.eq_ignore_ascii_case("Write-Output")
            || first.text.eq_ignore_ascii_case("echo"))
        && prev.words.len() == 2
    {
        return Input::Text {
            text: prev.words[1].text.clone(),
            dynamic: prev.words[1].is_dynamic(),
            label: "piped output",
        };
    }
    Input::PipeCommand
}

// ---------------------------------------------------------------------------
// Bash parser
// ---------------------------------------------------------------------------

struct PendingHeredoc {
    cmd_idx: usize,
    delimiter: String,
    strip_tabs: bool,
    expand: bool,
}

fn parse_bash(src: &str) -> Vec<Command> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut commands: Vec<Command> = vec![Command::new(false)];
    let mut pending: Vec<PendingHeredoc> = Vec::new();
    let mut expect_input_file = false;
    let mut expect_herestring = false;
    let mut expect_heredoc: Option<bool> = None; // Some(strip_tabs)

    while i < len {
        let b = bytes[i];

        // Horizontal whitespace
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }

        // Line continuation outside quotes
        if b == b'\\' && i + 1 < len && (bytes[i + 1] == b'\n' || bytes[i + 1] == b'\r') {
            i += 1;
            if bytes[i] == b'\r' && i + 1 < len && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        // Newline ends the current command and consumes any queued heredoc bodies.
        if b == b'\n' {
            i += 1;
            for doc in pending.drain(..) {
                let (body, next_i) = read_bash_heredoc_body(src, i, &doc.delimiter, doc.strip_tabs);
                i = next_i;
                let dynamic = doc.expand && has_bash_expansion(&body);
                if let Some(cmd) = commands.get_mut(doc.cmd_idx) {
                    cmd.stdin = Some(Input::Text {
                        text: body,
                        dynamic,
                        label: "here-document",
                    });
                }
            }
            expect_input_file = false;
            expect_herestring = false;
            expect_heredoc = None;
            if !commands.last().is_none_or(|c| c.words.is_empty()) {
                commands.push(Command::new(false));
            }
            continue;
        }

        // Comment (starts at a word boundary)
        if b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Command separators & grouping
        if matches!(b, b';' | b'(' | b')' | b'{' | b'}') {
            i += 1;
            expect_input_file = false;
            expect_herestring = false;
            expect_heredoc = None;
            if !commands.last().is_none_or(|c| c.words.is_empty()) {
                commands.push(Command::new(false));
            }
            continue;
        }

        if b == b'&' {
            if i + 1 < len && bytes[i + 1] == b'&' {
                i += 2;
            } else {
                i += 1;
            }
            expect_input_file = false;
            expect_herestring = false;
            expect_heredoc = None;
            if !commands.last().is_none_or(|c| c.words.is_empty()) {
                commands.push(Command::new(false));
            }
            continue;
        }

        if b == b'|' {
            let is_or = i + 1 < len && bytes[i + 1] == b'|';
            if is_or || (i + 1 < len && bytes[i + 1] == b'&') {
                i += 2;
            } else {
                i += 1;
            }
            expect_input_file = false;
            expect_herestring = false;
            expect_heredoc = None;
            if !commands.last().is_none_or(|c| c.words.is_empty()) {
                commands.push(Command::new(!is_or));
            }
            continue;
        }

        // Redirections
        if b == b'<' {
            if i + 2 < len && bytes[i + 1] == b'<' && bytes[i + 2] == b'<' {
                i += 3;
                expect_herestring = true;
            } else if i + 1 < len && bytes[i + 1] == b'<' {
                i += 2;
                let strip_tabs = if i < len && bytes[i] == b'-' {
                    i += 1;
                    true
                } else {
                    false
                };
                expect_heredoc = Some(strip_tabs);
            } else {
                i += 1;
                if i < len && matches!(bytes[i], b'&' | b'>') {
                    i += 1;
                } else {
                    expect_input_file = true;
                }
            }
            continue;
        }

        if b == b'>' {
            i += 1;
            if i < len && matches!(bytes[i], b'>' | b'&' | b'|') {
                i += 1;
            }
            // Skip the redirection target word so it does not pollute command arguments.
            while i < len && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i < len && !is_bash_meta(bytes[i]) {
                let (_, next_i) = read_bash_word(src, i);
                i = next_i;
            }
            continue;
        }

        // Fd-prefixed output redirect like `2>&1` or `2>/dev/null`
        if b.is_ascii_digit() {
            let mut j = i;
            while j < len && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j < len && bytes[j] == b'>' {
                i = j;
                continue;
            }
        }

        let (word, next_i) = read_bash_word(src, i);
        i = next_i;

        let cmd_idx = commands.len() - 1;
        if let Some(strip_tabs) = expect_heredoc.take() {
            if !word.text.is_empty() {
                pending.push(PendingHeredoc {
                    cmd_idx,
                    delimiter: word.text,
                    strip_tabs,
                    expand: !word.quoted,
                });
            }
        } else if expect_herestring {
            expect_herestring = false;
            let dynamic = word.is_dynamic();
            commands[cmd_idx].stdin = Some(Input::Text {
                text: word.text,
                dynamic,
                label: "here-string",
            });
        } else if expect_input_file {
            expect_input_file = false;
            let dynamic = word.is_dynamic();
            commands[cmd_idx].stdin = Some(Input::File {
                path: word.text,
                dynamic,
            });
        } else {
            commands[cmd_idx].words.push(word);
        }
    }

    if commands.last().is_some_and(|c| c.words.is_empty()) {
        commands.pop();
    }
    commands
}

fn is_bash_meta(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')' | b'{' | b'}'
    )
}

fn read_bash_word(src: &str, start: usize) -> (Word, usize) {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = start;
    let mut word = Word::new();

    while i < len {
        let b = bytes[i];
        if is_bash_meta(b) {
            break;
        }
        match b {
            b'\'' => {
                word.quoted = true;
                i += 1;
                let s = i;
                while i < len && bytes[i] != b'\'' {
                    i += 1;
                }
                word.text.push_str(&src[s..i]);
                if i < len {
                    i += 1;
                }
            }
            b'"' => {
                word.quoted = true;
                i = read_bash_double_quoted(src, i + 1, &mut word);
            }
            b'\\' => {
                word.quoted = true;
                i += 1;
                if i >= len {
                    break;
                }
                if bytes[i] == b'\n' {
                    i += 1;
                } else if bytes[i] == b'\r' && i + 1 < len && bytes[i + 1] == b'\n' {
                    i += 2;
                } else {
                    let ch = src[i..].chars().next().unwrap();
                    word.text.push(ch);
                    i += ch.len_utf8();
                }
            }
            b'$' => {
                i = read_bash_dollar(src, i, &mut word, false);
            }
            b'`' => {
                word.mark_dynamic();
                i = skip_backtick(src, i);
            }
            _ => {
                let ch = src[i..].chars().next().unwrap();
                word.text.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    (word, i)
}

fn read_bash_double_quoted(src: &str, mut i: usize, word: &mut Word) -> usize {
    let bytes = src.as_bytes();
    let len = bytes.len();
    while i < len {
        match bytes[i] {
            b'"' => return i + 1,
            b'\\' if i + 1 < len => {
                let next = bytes[i + 1];
                if matches!(next, b'$' | b'`' | b'"' | b'\\') {
                    word.text.push(next as char);
                    i += 2;
                } else if next == b'\n' {
                    i += 2;
                } else if next == b'\r' && i + 2 < len && bytes[i + 2] == b'\n' {
                    i += 3;
                } else {
                    word.text.push('\\');
                    i += 1;
                }
            }
            b'$' => {
                i = read_bash_dollar(src, i, word, true);
            }
            b'`' => {
                word.mark_dynamic();
                i = skip_backtick(src, i);
            }
            _ => {
                let ch = src[i..].chars().next().unwrap();
                word.text.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    i
}

fn read_bash_dollar(src: &str, i: usize, word: &mut Word, in_double_quotes: bool) -> usize {
    let bytes = src.as_bytes();
    let len = bytes.len();
    if i + 1 >= len {
        word.text.push('$');
        return i + 1;
    }
    match bytes[i + 1] {
        b'\'' if !in_double_quotes => {
            word.quoted = true;
            read_ansi_c_quote(src, i + 2, &mut word.text)
        }
        b'"' if !in_double_quotes => {
            word.quoted = true;
            read_bash_double_quoted(src, i + 2, word)
        }
        b'(' => {
            // Arithmetic expansion $((...)) is always dynamic.
            if i + 2 < len && bytes[i + 2] == b'(' {
                word.mark_dynamic();
                return skip_balanced_parens(src, i + 1, b'\\');
            }
            let end = skip_balanced_parens(src, i + 1, b'\\');
            let inner = &src[i + 2..end.saturating_sub(1)];
            // Recognise the standard Bash idiom `$(cat <<'EOF'\n...\nEOF\n)` statically.
            if let Some((body, dynamic)) = extract_static_cat_heredoc(inner) {
                word.text.push_str(&body);
                if dynamic {
                    word.mark_dynamic();
                }
            } else {
                word.mark_dynamic();
            }
            end
        }
        b'{' => {
            word.mark_dynamic();
            skip_balanced_braces(src, i + 1, b'\\')
        }
        c if is_bash_var_start(c) => {
            word.mark_dynamic();
            let mut j = i + 2;
            if c.is_ascii_alphabetic() || c == b'_' {
                while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
            }
            j
        }
        _ => {
            word.text.push('$');
            i + 1
        }
    }
}

fn is_bash_var_start(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@' | b'*' | b'#' | b'?' | b'-' | b'$' | b'!')
}

fn read_ansi_c_quote(src: &str, mut i: usize, out: &mut String) -> usize {
    let bytes = src.as_bytes();
    let len = bytes.len();
    while i < len {
        match bytes[i] {
            b'\'' => return i + 1,
            b'\\' if i + 1 < len => {
                i += 1;
                match bytes[i] {
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'a' => out.push('\x07'),
                    b'b' => out.push('\x08'),
                    b'e' | b'E' => out.push('\x1b'),
                    b'f' => out.push('\x0c'),
                    b'v' => out.push('\x0b'),
                    b'\\' => out.push('\\'),
                    b'\'' => out.push('\''),
                    b'"' => out.push('"'),
                    b'x' => {
                        let (val, next) = read_hex(bytes, i + 1, 2);
                        if let Some(ch) = char::from_u32(val) {
                            out.push(ch);
                        }
                        i = next;
                        continue;
                    }
                    b'u' => {
                        let (val, next) = read_hex(bytes, i + 1, 4);
                        if let Some(ch) = char::from_u32(val) {
                            out.push(ch);
                        }
                        i = next;
                        continue;
                    }
                    b'U' => {
                        let (val, next) = read_hex(bytes, i + 1, 8);
                        if let Some(ch) = char::from_u32(val) {
                            out.push(ch);
                        }
                        i = next;
                        continue;
                    }
                    c => out.push(c as char),
                }
                i += 1;
            }
            _ => {
                let ch = src[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    i
}

fn read_hex(bytes: &[u8], mut i: usize, max: usize) -> (u32, usize) {
    let mut val = 0u32;
    let mut count = 0;
    while i < bytes.len() && count < max {
        let Some(digit) = (bytes[i] as char).to_digit(16) else {
            break;
        };
        val = (val << 4) | digit;
        i += 1;
        count += 1;
    }
    (val, i)
}

fn skip_backtick(src: &str, mut i: usize) -> usize {
    let bytes = src.as_bytes();
    let len = bytes.len();
    i += 1; // skip opening `
    while i < len {
        match bytes[i] {
            b'\\' if i + 1 < len => i += 2,
            b'`' => return i + 1,
            _ => i += 1,
        }
    }
    i
}

fn skip_balanced_braces(src: &str, mut i: usize, escape: u8) -> usize {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut depth = 0usize;
    while i < len {
        match bytes[i] {
            b if b == escape && i + 1 < len => i += 2,
            b'\'' => {
                i += 1;
                while i < len && bytes[i] != b'\'' {
                    i += 1;
                }
                if i < len {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < len && bytes[i] != b'"' {
                    if bytes[i] == escape && i + 1 < len {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if i < len {
                    i += 1;
                }
            }
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => i += 1,
        }
    }
    i
}

/// Skips a balanced `(...)` starting at the opening `(`. Handles quotes and nested parens
/// iteratively so deeply nested or huge inputs cannot overflow the stack.
fn skip_balanced_parens(src: &str, mut i: usize, escape: u8) -> usize {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    // Track simple heredocs inside `$(cat <<'EOF'\n...\nEOF)` so quotes inside the body
    // do not confuse paren matching.
    while i < len {
        if escape == b'\\'
            && !in_single
            && !in_double
            && depth == 1
            && bytes[i] == b'<'
            && i + 1 < len
            && bytes[i + 1] == b'<'
        {
            let mut j = i + 2;
            let strip_tabs = if j < len && bytes[j] == b'-' {
                j += 1;
                true
            } else {
                false
            };
            while j < len && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            let (delim, after_delim) = read_bash_word(src, j);
            if !delim.text.is_empty()
                && let Some(nl) = src[after_delim..].find('\n')
            {
                let body_start = after_delim + nl + 1;
                let (_, after_body) =
                    read_bash_heredoc_body(src, body_start, &delim.text, strip_tabs);
                i = after_body;
                continue;
            }
        }
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == escape && i + 1 < len {
                i += 2;
            } else if b == b'"' {
                in_double = false;
                i += 1;
            } else {
                i += 1;
            }
            continue;
        }
        match b {
            b if b == escape && i + 1 < len => i += 2,
            b'\'' => {
                in_single = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                i += 1;
            }
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                i += 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => i += 1,
        }
    }
    i
}

/// Recognises `cat <<'EOF'\n...\nEOF` (or `<<EOF` / `<<-EOF`) inside `$(...)`.
fn extract_static_cat_heredoc(inner: &str) -> Option<(String, bool)> {
    let trimmed = inner.trim_start();
    let rest = trimmed.strip_prefix("cat")?;
    if !rest.starts_with([' ', '\t', '<']) {
        return None;
    }
    let rest = rest.trim_start_matches([' ', '\t']);
    let rest = rest.strip_prefix("<<")?;
    let (strip_tabs, rest) = match rest.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, rest),
    };
    let rest = rest.trim_start_matches([' ', '\t']);
    let (delim, consumed) = read_bash_word(rest, 0);
    if delim.text.is_empty() || delim.is_dynamic() {
        return None;
    }
    let after_delim = &rest[consumed..];
    let nl = after_delim.find('\n')?;
    // Nothing else on the `cat <<EOF` line besides horizontal whitespace.
    if !after_delim[..nl].trim().is_empty() {
        return None;
    }
    let (body, after_body) = read_bash_heredoc_body(after_delim, nl + 1, &delim.text, strip_tabs);
    // Reject if there are extra commands after the heredoc inside `$(...)`.
    if !after_delim[after_body..].trim().is_empty() {
        return None;
    }
    let dynamic = !delim.quoted && has_bash_expansion(&body);
    Some((body, dynamic))
}

fn read_bash_heredoc_body(
    src: &str,
    mut i: usize,
    delimiter: &str,
    strip_tabs: bool,
) -> (String, usize) {
    let len = src.len();
    let mut body = String::new();
    while i < len {
        let line_start = i;
        let line_end = src[i..].find('\n').map_or(len, |off| i + off);
        let raw_line = src[line_start..line_end].trim_end_matches('\r');
        let line = if strip_tabs {
            raw_line.trim_start_matches('\t')
        } else {
            raw_line
        };
        let next_i = if line_end < len { line_end + 1 } else { len };
        if line == delimiter {
            return (body, next_i);
        }
        if !body.is_empty() {
            body.push('\n');
        }
        body.push_str(line);
        i = next_i;
    }
    (body, i)
}

fn has_bash_expansion(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if i + 1 < bytes.len() => i += 2,
            b'`' => return true,
            b'$' if i + 1 < bytes.len() => {
                let next = bytes[i + 1];
                if next == b'(' || next == b'{' || is_bash_var_start(next) {
                    return true;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    false
}

// ---------------------------------------------------------------------------
// PowerShell parser
// ---------------------------------------------------------------------------

fn parse_powershell(src: &str) -> Vec<Command> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut commands: Vec<Command> = vec![Command::new(false)];

    while i < len {
        let b = bytes[i];

        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }

        // Backtick line continuation: ` followed by optional horizontal whitespace and newline.
        if b == b'`'
            && let Some(next_i) = skip_ps_line_continuation(bytes, i)
        {
            i = next_i;
            continue;
        }

        // Block comment <# ... #>
        if b == b'<' && i + 1 < len && bytes[i + 1] == b'#' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'#' && bytes[i + 1] == b'>') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }

        // Line comment # ...
        if b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Command separators
        if matches!(b, b'\n' | b';' | b'(' | b')' | b'{' | b'}') {
            i += 1;
            if !commands.last().is_none_or(|c| c.words.is_empty()) {
                commands.push(Command::new(false));
            }
            continue;
        }

        if b == b'&' {
            if i + 1 < len && bytes[i + 1] == b'&' {
                i += 2;
                if !commands.last().is_none_or(|c| c.words.is_empty()) {
                    commands.push(Command::new(false));
                }
                continue;
            }
            // In PowerShell, `&` at the start of a command is the call operator (`& gh ...`).
            if commands.last().is_some_and(|c| c.words.is_empty()) {
                i += 1;
                continue;
            }
            i += 1;
            commands.push(Command::new(false));
            continue;
        }

        if b == b'|' {
            let is_or = i + 1 < len && bytes[i + 1] == b'|';
            i += if is_or { 2 } else { 1 };
            if !commands.last().is_none_or(|c| c.words.is_empty()) {
                commands.push(Command::new(!is_or));
            }
            continue;
        }

        // PowerShell here-strings: @' ... '@ or @" ... "@
        if b == b'@'
            && i + 1 < len
            && matches!(bytes[i + 1], b'\'' | b'"')
            && let Some((word, next_i)) = try_read_ps_herestring(src, i)
        {
            commands.last_mut().unwrap().words.push(word);
            i = next_i;
            continue;
        }

        let (word, next_i) = read_ps_word(src, i);
        i = next_i;
        commands.last_mut().unwrap().words.push(word);
    }

    if commands.last().is_some_and(|c| c.words.is_empty()) {
        commands.pop();
    }
    commands
}

fn skip_ps_line_continuation(bytes: &[u8], i: usize) -> Option<usize> {
    let mut j = i + 1;
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'\r' {
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'\n' {
        Some(j + 1)
    } else {
        None
    }
}

fn try_read_ps_herestring(src: &str, start: usize) -> Option<(Word, usize)> {
    let bytes = src.as_bytes();
    let quote = bytes[start + 1];
    let mut j = start + 2;
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'\r' {
        j += 1;
    }
    if j >= bytes.len() || bytes[j] != b'\n' {
        return None;
    }
    j += 1;

    let mut raw = String::new();
    let mut i = j;
    while i < src.len() {
        let line_start = i;
        let line_end = src[i..].find('\n').map_or(src.len(), |off| i + off);
        let line = src[line_start..line_end].trim_end_matches('\r');
        // Closing delimiter must start at column 0 (`'@` or `"@`).
        if line.len() >= 2 && line.as_bytes()[0] == quote && line.as_bytes()[1] == b'@' {
            let close_end = line_start + 2;
            let mut word = Word::new();
            word.quoted = true;
            if quote == b'\'' {
                word.text = raw;
            } else {
                expand_ps_double_quoted_text(&raw, &mut word);
            }
            return Some((word, close_end));
        }
        if !raw.is_empty() {
            raw.push('\n');
        }
        raw.push_str(line);
        i = if line_end < src.len() {
            line_end + 1
        } else {
            src.len()
        };
    }

    let mut word = Word::new();
    word.quoted = true;
    if quote == b'\'' {
        word.text = raw;
    } else {
        expand_ps_double_quoted_text(&raw, &mut word);
    }
    Some((word, src.len()))
}

fn is_ps_meta(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'{' | b'}'
    )
}

fn read_ps_word(src: &str, start: usize) -> (Word, usize) {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = start;
    let mut word = Word::new();

    while i < len {
        let b = bytes[i];
        if is_ps_meta(b) {
            break;
        }
        match b {
            b'\'' => {
                word.quoted = true;
                i += 1;
                while i < len {
                    if bytes[i] == b'\'' {
                        if i + 1 < len && bytes[i + 1] == b'\'' {
                            word.text.push('\'');
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        let ch = src[i..].chars().next().unwrap();
                        word.text.push(ch);
                        i += ch.len_utf8();
                    }
                }
            }
            b'"' => {
                word.quoted = true;
                i = read_ps_double_quoted(src, i + 1, &mut word);
            }
            b'`' => {
                if let Some(next_i) = skip_ps_line_continuation(bytes, i) {
                    return (word, next_i);
                }
                word.quoted = true;
                i = read_ps_backtick(src, i + 1, &mut word.text);
            }
            b'$' => {
                i = read_ps_dollar(src, i, &mut word);
            }
            b'@' if i + 1 < len && bytes[i + 1] == b'(' => {
                word.mark_dynamic();
                i = skip_balanced_parens(src, i + 1, b'`');
            }
            _ => {
                let ch = src[i..].chars().next().unwrap();
                word.text.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    (word, i)
}

fn read_ps_double_quoted(src: &str, mut i: usize, word: &mut Word) -> usize {
    let bytes = src.as_bytes();
    let len = bytes.len();
    while i < len {
        match bytes[i] {
            b'"' => {
                if i + 1 < len && bytes[i + 1] == b'"' {
                    word.text.push('"');
                    i += 2;
                } else {
                    return i + 1;
                }
            }
            b'`' => {
                i = read_ps_backtick(src, i + 1, &mut word.text);
            }
            b'$' => {
                i = read_ps_dollar(src, i, word);
            }
            _ => {
                let ch = src[i..].chars().next().unwrap();
                word.text.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    i
}

fn expand_ps_double_quoted_text(src: &str, word: &mut Word) {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        match bytes[i] {
            b'`' => {
                i = read_ps_backtick(src, i + 1, &mut word.text);
            }
            b'$' => {
                i = read_ps_dollar(src, i, word);
            }
            _ => {
                let ch = src[i..].chars().next().unwrap();
                word.text.push(ch);
                i += ch.len_utf8();
            }
        }
    }
}

fn read_ps_backtick(src: &str, i: usize, out: &mut String) -> usize {
    let bytes = src.as_bytes();
    if i >= bytes.len() {
        return i;
    }
    match bytes[i] {
        b'n' => out.push('\n'),
        b'r' => out.push('\r'),
        b't' => out.push('\t'),
        b'0' => out.push('\0'),
        b'a' => out.push('\x07'),
        b'b' => out.push('\x08'),
        b'e' => out.push('\x1b'),
        b'f' => out.push('\x0c'),
        b'v' => out.push('\x0b'),
        b'u' if i + 1 < bytes.len() && bytes[i + 1] == b'{' => {
            if let Some(end) = src[i + 2..].find('}') {
                let hex = &src[i + 2..i + 2 + end];
                if let Ok(val) = u32::from_str_radix(hex, 16)
                    && let Some(ch) = char::from_u32(val)
                {
                    out.push(ch);
                }
                return i + 3 + end;
            }
            out.push('u');
        }
        _ => {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            return i + ch.len_utf8();
        }
    }
    i + 1
}

fn read_ps_dollar(src: &str, i: usize, word: &mut Word) -> usize {
    let bytes = src.as_bytes();
    let len = bytes.len();
    if i + 1 >= len {
        word.text.push('$');
        return i + 1;
    }
    match bytes[i + 1] {
        b'(' => {
            word.mark_dynamic();
            skip_balanced_parens(src, i + 1, b'`')
        }
        b'{' => {
            word.mark_dynamic();
            skip_balanced_braces(src, i + 1, b'`')
        }
        c if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'?' | b'^' | b'$') => {
            word.mark_dynamic();
            let mut j = i + 2;
            while j < len && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b':')) {
                j += 1;
            }
            j
        }
        _ => {
            word.text.push('$');
            i + 1
        }
    }
}
