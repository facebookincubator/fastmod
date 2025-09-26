/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use std::borrow::Cow;
use std::cmp::min;
use std::collections::HashSet;
use std::env;
use std::fmt;
use std::fs;
use std::fs::read_to_string;
use std::io;
use std::io::IsTerminal;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;
use std::process::exit;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::mpsc::sync_channel;
use std::thread;

use anyhow::Context;
use anyhow::Error;
use anyhow::ensure;
use argfile::Argument;
use clap::Parser;
use crossterm::event::Event;
use crossterm::event::KeyCode;
use crossterm::event::KeyEventKind;
use crossterm::event::KeyModifiers;
use grep::regex::RegexMatcher;
use grep::regex::RegexMatcherBuilder;
use grep::searcher::BinaryDetection;
use grep::searcher::Searcher;
use grep::searcher::SearcherBuilder;
use grep::searcher::Sink;
use grep::searcher::SinkMatch;
use ignore::WalkBuilder;
use ignore::WalkState;
use ignore::overrides::OverrideBuilder;
use regex::Regex;
use regex::RegexBuilder;
use similar::{Change, ChangeTag, TextDiff};
use tempfile::NamedTempFile;

mod terminal;

use rprompt::prompt_reply_from_bufread;

use crate::terminal::{fg, reset, print_colored_bold, Color};

type Result<T> = ::std::result::Result<T, Error>;

#[derive(Clone)]
enum FileSet {
    Extensions(Vec<String>),
    Glob {
        matches: Vec<String>,
        case_insensitive: bool,
    },
}

#[derive(Debug, Parser)]
#[command(
    name = "fastmod",
    about = "fastmod is a fast partial replacement for codemod.",
    version,
    long_about = "fastmod is a tool to assist you with large-scale codebase refactors
that can be partially automated but still require human oversight and occasional
intervention.

Example: Let's say you're deprecating your use of the <font> tag. From the
command line, you might make progress by running:

  fastmod -m -d www --extensions php,html \\
      '<font *color=\"?(.*?)\"?>(.*?)</font>' \\
      '<span style=\"color: ${1};\">${2}</span>'

For each match of the regex, you'll be shown a colored diff and asked if you
want to accept the change, reject it, or edit the line in question in your
$EDITOR of choice.

NOTE: Whereas codemod uses Python regexes, fastmod uses the Rust regex
crate, which supports a slightly different regex syntax and does not
support look around or backreferences. In particular, use ${1} instead
of \\1 to get the contents of the first capture group, and use $$ to
write a literal $ in the replacement string. See
https://docs.rs/regex#syntax for details.

A consequence of this syntax is that the use of single quotes instead
of double quotes around the replacment text is important, because the
bash shell itself cares about the $ character in double-quoted
strings. If you must double-quote your input text, be careful to
escape $ characters properly!

Any path argument, whether to --dir or a positional path, may be given
as @FILE to read more arguments from FILE, one per line (handy for long
file lists, e.g. from `xbgs -l`). Relative paths resolve against the
current directory. Expansion is single-level: `@FILE`
lines inside FILE are literal paths, not expanded further. The match
regex and replacement are never expanded, so `@`-prefixed patterns
like `@property` keep working."
)]
struct Args {
    #[arg(
        short = 'm',
        long = "multiline",
        help = "Have regex work over multiple lines (i.e., have dot match newlines)."
    )]
    multiline: bool,

    #[arg(
        short = 'd',
        long = "dir",
        value_name = "DIR",
        num_args = 1,
        help = "The path whose descendent files are to be explored.",
        long_help = "The path whose descendent files are to be explored.
Included as a flag instead of a positional argument for
compatibility with the original codemod."
    )]
    dir: Vec<String>,

    #[arg(
        index = 3,
        value_name = "FILE OR DIR",
        help = "Paths whose descendent files are to be explored."
    )]
    file_or_dir: Vec<String>,

    #[arg(
        short = 'i',
        long = "ignore-case",
        help = "Perform case-insensitive search."
    )]
    ignore_case: bool,

    #[arg(
        short = 'e',
        long = "extensions",
        value_name = "EXTENSION",
        value_delimiter = ',',
        conflicts_with_all = ["glob", "iglob"],
        help = "A comma-delimited list of file extensions to process."
    )]
    extensions: Option<Vec<String>>,

    #[arg(
        short = 'g',
        long = "glob",
        value_name = "GLOB",
        num_args = 1..,
        conflicts_with = "iglob",
        help = "A space-delimited list of globs to process."
    )]
    glob: Option<Vec<String>>,

    #[arg(long = "hidden", help = "Search hidden files.")]
    hidden: bool,

    #[arg(short = 'u', long = "no-ignore", help = "Also search ignored files.")]
    no_ignore: bool,

    #[arg(
        long = "iglob",
        value_name = "IGLOB",
        num_args = 1..,
        help = "A space-delimited list of case-insensitive globs to process."
    )]
    iglob: Option<Vec<String>>,

    #[arg(
        long = "accept-all",
        help = "Automatically accept all changes (use with caution)."
    )]
    accept_all: bool,

    #[arg(
        long = "print-changed-files",
        help = "Print the paths of changed files. (Recommended to be combined with --accept-all.)"
    )]
    print_changed_files: bool,

    #[arg(
        short = 'F',
        long = "fixed-strings",
        help = "Treat REGEX as a literal string. Avoids the need to escape regex metacharacters (compare to ripgrep's option of the same name)."
    )]
    fixed_strings: bool,

    #[arg(
        long = "diff-tool",
        value_name = "COMMAND",
        help = "Use an external diff tool (e.g., difftastic, delta, colordiff).",
        long_help = "Use an external diff tool for displaying diffs instead of the built-in \
diff. The tool will be invoked with two temporary file paths \
as arguments (old content, new content). Examples:
  --diff-tool difft
  --diff-tool delta
  --diff-tool 'difft --color always'"
    )]
    diff_tool: Option<String>,

    #[arg(
        short = 'C',
        long = "context",
        value_name = "LINES",
        help = "Show LINES lines of context above and below each change (like grep -C). Defaults to fitting the terminal. Applies to the interactive diff display."
    )]
    context: Option<usize>,

    #[arg(index = 1, value_name = "REGEX", help = "Regular expression to match.")]
    match_regex: String,

    #[arg(index = 2, help = "Substitution to replace with.")]
    subst: String,
}

fn notify_fast_mode() {
    eprintln!("Fast mode activated. Sit back, relax, and enjoy the brief flight.");
}

fn run_editor(path: &Path, start_line: usize) -> Result<()> {
    let editor = env::var("EDITOR").unwrap_or_else(|_| String::from("vim"));
    let args: Vec<&str> = editor.split(' ').collect();
    let mut editor_cmd = {
        let mut cmd = Command::new(args[0])
            .args(&args[1..])
            .arg(format!("+{}", start_line))
            .arg(path)
            .spawn()
            .with_context(|| format!("Unable to launch editor {} on path {:?}", editor, path));
        if cfg!(target_os = "windows") && cmd.is_err() {
            // Windows-only fallback to notepad.exe.
            cmd = Command::new("notepad.exe")
                .arg(path)
                .spawn()
                .with_context(|| format!("Unable to launch editor notepad.exe on path {:?}", path));
        }
        cmd?
    };
    editor_cmd
        .wait()
        .context("Error waiting for editor to exit")?;
    Ok(())
}

fn looks_like_code(path: &Path) -> bool {
    let s = path.to_string_lossy();
    !s.ends_with('~') && !s.ends_with("tags") && !s.ends_with("TAGS")
}

struct RawModeGuard;

impl RawModeGuard {
    fn enable() -> Result<Self> {
        crossterm::terminal::enable_raw_mode().context("Unable to read user input")?;
        Ok(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if let Err(e) = crossterm::terminal::disable_raw_mode() {
            eprintln!("Warning: unable to restore terminal settings: {e:?}");
        }
    }
}

/// Map a keypress to a prompt answer. Ctrl-C / Ctrl-D deliberately bypass
/// `letters`: with SIGINT disabled by raw mode this is the only way out,
/// so it resolves on every prompt rather than only ones containing `q`.
fn key_to_reply(code: KeyCode, modifiers: KeyModifiers, letters: &str) -> Option<char> {
    if modifiers.contains(KeyModifiers::CONTROL) {
        // Raw mode disables SIGINT, so quit explicitly instead of trapping the user.
        return match code {
            KeyCode::Char('c') | KeyCode::Char('d') => Some('q'),
            _ => None,
        };
    }
    match code {
        KeyCode::Char(c) if letters.contains(c) => Some(c),
        _ => None,
    }
}

/// Whether a keypress abstains from answering: a bare Enter, or the Ctrl-J
/// a trailing Enter becomes when it lands while the tty is cooked between
/// prompts (ICRNL translates it to `\n`, which crossterm reports as Ctrl-J).
fn key_abstains(code: KeyCode, modifiers: KeyModifiers) -> bool {
    code == KeyCode::Enter
        || (code == KeyCode::Char('j') && modifiers.contains(KeyModifiers::CONTROL))
}

/// Echo a typed answer letter. Control keys stay silent.
fn echo_key(code: KeyCode, modifiers: KeyModifiers) {
    if let KeyCode::Char(c) = code
        && !modifiers.contains(KeyModifiers::CONTROL)
    {
        println!("{c}");
    }
}

/// What a key event means for the prompt loop. Pure and unit-testable;
/// `prompt_single_key` only handles terminal I/O around it.
enum KeyAction {
    /// Resolve the prompt with this answer.
    Answer(char),
    /// Ignore the key silently and keep waiting.
    Abstain,
    /// Nag and reprint the prompt.
    Reprompt,
}

fn key_action(
    kind: KeyEventKind,
    code: KeyCode,
    modifiers: KeyModifiers,
    letters: &str,
) -> KeyAction {
    // Releases and repeats are never answers: holding a key must not
    // mass-apply across files' prompts. (In legacy terminal mode repeats
    // arrive as fresh presses, which no reader can distinguish; intentional
    // bulk applies use the yes-to-all answer.)
    if kind != KeyEventKind::Press {
        return KeyAction::Abstain;
    }
    if key_abstains(code, modifiers) {
        return KeyAction::Abstain;
    }
    match key_to_reply(code, modifiers, letters) {
        Some(reply) => KeyAction::Answer(reply),
        None => KeyAction::Reprompt,
    }
}

fn prompt_single_key(prompt_text: &str, letters: &str) -> Result<char> {
    loop {
        print!("{prompt_text}");
        io::stdout().flush().context("Unable to write prompt")?;
        let reply = loop {
            // Hold raw mode only for the keypress itself: printing while raw
            // is on staircases output, since `\n` no longer returns the carriage.
            let key = {
                let _raw = RawModeGuard::enable()?;
                crossterm::event::read().context("Unable to read user input")?
            };
            match key {
                Event::Key(key) => match key_action(key.kind, key.code, key.modifiers, letters) {
                    KeyAction::Answer(reply) => {
                        echo_key(key.code, key.modifiers);
                        break Some(reply);
                    }
                    KeyAction::Abstain => continue,
                    KeyAction::Reprompt => {
                        echo_key(key.code, key.modifiers);
                        println!("Come again?");
                        break None;
                    }
                },
                _ => continue,
            }
        };
        if let Some(reply) = reply {
            return Ok(reply);
        }
    }
}

/// Expand `@FILE` values in already-parsed path arguments to the arguments
/// listed in FILE (one per line, resolved against the current directory).
/// Expansion is single-level, like response files in most tools: a `@FILE`
/// files in most tools: a `@FILE` line inside an argfile splices as a
/// literal path and is never expanded again, so cyclic argfiles terminate
/// instead of hanging. Only path arguments are expanded: the match regex
/// and substitution pass through untouched, so `@`-prefixed patterns like
/// `@property` keep working.
fn expand_path_args(values: Vec<String>) -> Result<Vec<String>> {
    let mut expanded = Vec::with_capacity(values.len());
    for value in values {
        let Some(rest) = value.strip_prefix(argfile::PREFIX) else {
            expanded.push(value);
            continue;
        };
        let contents =
            read_to_string(rest).with_context(|| format!("Unable to read argfile {rest:?}"))?;
        expanded.extend(
            argfile::parse_fromfile(&contents, argfile::PREFIX)
                .into_iter()
                .map(|arg| match arg {
                    Argument::PassThrough(arg) => arg.to_string_lossy().into_owned(),
                    Argument::Path(path) => path.to_string_lossy().into_owned(),
                }),
        );
    }
    Ok(expanded.into_iter().filter(|s| !s.is_empty()).collect())
}

fn prompt(prompt_text: &str, letters: &str, default: Option<char>) -> Result<char> {
    if io::stdin().is_terminal() {
        prompt_single_key(prompt_text, letters)
    } else {
        prompt_line(prompt_text, letters, default)
    }
}

fn prompt_line(prompt_text: &str, letters: &str, default: Option<char>) -> Result<char> {
    loop {
        let input =
            prompt_reply_from_bufread(&mut io::stdin().lock(), &mut io::stdout(), prompt_text)
                .context("Unable to read user input")?;
        if input.is_empty()
            && let Some(default) = default
        {
            return Ok(default);
        }
        if input.len() == 1 && letters.contains(&input) {
            return Ok(input.chars().next().unwrap());
        }
        println!("Come again?")
    }
}

fn walk_builder_with_file_set(dirs: Vec<&str>, file_set: Option<FileSet>) -> Result<WalkBuilder> {
    ensure!(!dirs.is_empty(), "must provide at least one path to walk!");
    let mut builder = WalkBuilder::new(dirs[0]);
    for dir in &dirs[1..] {
        builder.add(dir);
    }
    if let Some(file_set) = file_set {
        use crate::FileSet::*;
        match file_set {
            Extensions(e) => {
                let mut override_builder = OverrideBuilder::new(".");
                for ext in e {
                    override_builder
                        .add(&format!("*.{}", ext))
                        .context("Unable to register extension with directory walker")?;
                }
                builder.overrides(
                    override_builder
                        .build()
                        .context("Unable to register extensions with directory walker")?,
                );
            }
            Glob {
                matches,
                case_insensitive,
            } => {
                let mut override_builder = OverrideBuilder::new(".");
                // Case sensitivity needs to be added before the patterns are.
                if case_insensitive {
                    override_builder
                        .case_insensitive(true)
                        .context("Unable to toggle case sensitivity")?;
                }
                for file in matches {
                    override_builder
                        .add(&file)
                        .context("Unable to register glob with directory walker")?;
                }
                builder.overrides(
                    override_builder
                        .build()
                        .context("Unable to register glob with directory walker")?,
                );
            }
        }
    }
    Ok(builder)
}

fn display_warning(error: &Error) -> DisplayWarning {
    DisplayWarning { inner: error }
}

fn make_searcher() -> Searcher {
    SearcherBuilder::new()
        .line_number(false)
        .multi_line(true)
        .binary_detection(BinaryDetection::quit(b'\x00'))
        .bom_sniffing(false)
        .build()
}

fn file_contents_if_matches(
    searcher: &mut Searcher,
    matcher: &RegexMatcher,
    path: &Path,
) -> Option<String> {
    let mut sink = FastmodSink::new();
    if let Err(e) = searcher.search_path(matcher, path, &mut sink) {
        eprintln!("{}", display_warning(&e.into()));
    };
    if sink.did_match {
        match read_to_string(path) {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("{}", display_warning(&e.into()));
                None
            }
        }
    } else {
        None
    }
}

#[derive(Debug)]
struct DisplayWarning<'a> {
    inner: &'a Error,
}

impl<'a> fmt::Display for DisplayWarning<'a> {
    fn fmt(&self, fmt: &mut fmt::Formatter) -> fmt::Result {
        writeln!(fmt, "Warning: {:?}", self.inner)?;
        Ok(())
    }
}

struct FastmodSink {
    did_match: bool,
}

impl FastmodSink {
    fn new() -> Self {
        Self { did_match: false }
    }
}

struct Fastmod {
    yes_to_all: bool,
    hidden: bool,
    no_ignore: bool,
    changed_files: Option<Vec<PathBuf>>,
    diff_tool: Option<String>,
    context: Option<usize>,
}

/// What the user decided for one patch. `q` quits the process inside
/// `ask_about_patch` and never produces a verdict, so there is deliberately
/// no Quit variant.
enum PatchVerdict {
    /// Apply the replacement (`y`, and `A` once yes-to-all is set).
    Applied,
    /// Apply, then the user edited the file in `$EDITOR` (`E`).
    AppliedThenEdited,
    /// The user edited the file without applying (`e`).
    EditedOnly,
    /// Skip this match (`n`, or an empty diff that needs no prompt).
    Declined,
    /// Skip the rest of the file (`s`).
    SkipFile,
}

impl Sink for FastmodSink {
    type Error = std::io::Error;

    fn matched(
        &mut self,
        _searcher: &Searcher,
        _mat: &SinkMatch,
    ) -> std::result::Result<bool, std::io::Error> {
        self.did_match = true;
        Ok(false)
    }
}

fn backward_to_char_boundary(s: &str, mut index: usize) -> usize {
    while !s.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn to_char_boundary(s: &str, mut index: usize) -> usize {
    while !s.is_char_boundary(index) {
        index += 1;
    }
    index
}

/// Next search offset after a match: past its end, or past the following
/// character when the match was empty (mirroring `captures_iter`, which
/// would otherwise yield the same empty match forever).
fn advance_past(contents: &str, m_start: usize, m_end: usize) -> usize {
    if m_start == m_end {
        to_char_boundary(contents, m_end + 1)
    } else {
        m_end
    }
}

fn context_lines(terminal_height: Option<usize>) -> usize {
    terminal_height.unwrap_or(25).saturating_sub(20)
}

impl Fastmod {
    fn new(
        accept_all: bool,
        hidden: bool,
        no_ignore: bool,
        print_changed_files: bool,
        diff_tool: Option<String>,
    ) -> Fastmod {
        Fastmod {
            yes_to_all: accept_all,
            hidden,
            no_ignore,
            changed_files: if print_changed_files {
                Some(Vec::new())
            } else {
                None
            },
            diff_tool,
            context: None,
        }
    }

    fn save(&mut self, path: &Path, text: &str) -> Result<()> {
        fs::write(path, text).with_context(|| format!("Unable to write to {:?}", path))?;
        self.record_change(path.to_owned());
        Ok(())
    }

    fn record_change(&mut self, path: PathBuf) {
        if let Some(ref mut changed_files) = self.changed_files {
            changed_files.push(path);
        }
    }

    fn print_changed_files_if_needed(&mut self) {
        if let Some(ref mut changed_files) = self.changed_files {
            changed_files.sort();
            for file in changed_files {
                println!("{}", file.display());
            }
        }
    }

    // Returns true if the file was changed, false otherwise.
    fn fast_patch(
        &mut self,
        regex: &Regex,
        subst: &str,
        path: &Path,
        contents: &str,
    ) -> Result<bool> {
        let new_contents = regex.replace_all(contents, subst);
        match new_contents {
            Cow::Borrowed(_) => Ok(false),
            Cow::Owned(_) => {
                self.save(path, &new_contents)?;
                Ok(true)
            }
        }
    }

    fn present_and_apply_patches(
        &mut self,
        regex: &Regex,
        subst: &str,
        path: &Path,
        mut contents: String,
    ) -> Result<()> {
        // Single pass over each snapshot of the file: matching, prompting,
        // and output building all walk forward together, so each match costs
        // O(match) instead of O(file). The user can still edit the file
        // mid-run (`e`/`E`); only then is it re-read, and the pass resumes
        // at a defined position past the already-answered matches.
        let mut pos = 0;
        loop {
            match self.apply_patches_pass(regex, subst, path, &contents, pos)? {
                None => return Ok(()),
                Some(resume) => {
                    contents = read_to_string(path)?;
                    pos = to_char_boundary(&contents, resume.min(contents.len()));
                }
            }
        }
    }

    /// One prompt pass over `contents` starting at `pos`.
    ///
    /// Returns the resume position when the user edited the file (`E`/`e`):
    /// the caller re-reads the file and restarts the pass there. Returns
    /// `None` when every match has been answered. The disk is always current
    /// on return: every accept saves through `ask_about_patch`.
    fn apply_patches_pass(
        &mut self,
        regex: &Regex,
        subst: &str,
        path: &Path,
        contents: &str,
        pos: usize,
    ) -> Result<Option<usize>> {
        let mut last = 0;
        let mut output = String::new();
        let mut line_count = 0usize;
        let mut pending = false;
        // The current full-file state, for the diff display and `save()`.
        // It starts as a copy of the snapshot and only moves forward on
        // accepts, so every prompted diff spans exactly one patch: diffing
        // each candidate against the original snapshot would make prompt N
        // show N-1 stale hunks and the pass quadratic.
        let mut current = contents.to_owned();
        // Matches arrive in order from `pos` (nonzero only after an edit
        // resume, always a char boundary after forward rounding), so a match
        // straddling the resume point is still found — the old suffix search
        // found it too. The loop ends on the empty match at EOF.
        let mut search_from = pos;
        // End of the last yielded non-empty match: an empty match starting
        // there is never yielded by the crate iterator (e.g. `a*` on "aab"
        // yields [0,2),[3,3), never [2,2)), so the loop skips it too.
        let mut prev_nonempty_end: Option<usize> = None;
        while let Some(caps) = regex.captures_at(contents, search_from) {
            let m = caps.get(0).unwrap();
            let (m_start, m_end) = (m.start(), m.end());
            if m_start == m_end && m_start == contents.len() {
                break;
            }
            if m_start == m_end && prev_nonempty_end == Some(m_start) {
                search_from = to_char_boundary(contents, m_end + 1);
                continue;
            }
            prev_nonempty_end = if m_start == m_end { None } else { Some(m_end) };
            // The gap is undecided no longer: output ends at `m_start`.
            output.push_str(&contents[last..m_start]);
            line_count += contents[last..m_start].matches('\n').count();
            let start_line = line_count + 1;
            let mut expanded = String::new();
            caps.expand(subst, &mut expanded);
            // End line of the MATCHED range in current-file coordinates: the
            // row of the match's last byte (parity with the old
            // index_to_row_col rule, which read the pre-replacement text).
            // A match spanning lines shows a range even when the expansion
            // is a single line, and vice versa. Back off to a char boundary
            // first: the last byte may sit inside a multibyte character.
            let match_end =
                backward_to_char_boundary(contents, m_end.saturating_sub(1).max(m_start));
            let end_line = start_line + contents[m_start..match_end].matches('\n').count();
            if self.yes_to_all {
                // No prompt (initial `--accept-all` or mid-file `A`): apply
                // silently. Unlike the prompted path this prints no diff;
                // the single save below covers the whole tail. A no-op
                // expansion (equal to the matched text) applies nothing, so
                // the file is neither rewritten nor reported as changed —
                // the prompted path's empty-diff check does the same.
                if expanded != contents[m_start..m_end] {
                    output.push_str(&expanded);
                    pending = true;
                } else {
                    output.push_str(&contents[m_start..m_end]);
                }
                line_count += contents[m_start..m_end].matches('\n').count();
                last = m_end;
                search_from = advance_past(contents, m_start, m_end);
                continue;
            }
            // Full candidate file: the diff display and `save()` need it.
            // Diffing against `current` (not the snapshot) keeps every
            // prompt at one hunk, exactly as the old re-read loop showed.
            let mut new_contents = String::with_capacity(contents.len() + expanded.len());
            new_contents.push_str(&output);
            new_contents.push_str(&expanded);
            new_contents.push_str(&contents[m_end..]);
            match self.ask_about_patch(path, &current, start_line, end_line, &new_contents)? {
                PatchVerdict::Applied => {
                    output.push_str(&expanded);
                    line_count += expanded.matches('\n').count();
                    last = m_end;
                    search_from = advance_past(contents, m_start, m_end);
                    pending = false;
                    current = new_contents;
                }
                // The file changed under us; the resume positions below are
                // in the re-read file's coordinates.
                PatchVerdict::AppliedThenEdited => {
                    // Ensure forward progress when the handled match was
                    // zero-length (the old `+1 if zero-length` advance),
                    // else the same empty match is offered again.
                    let step = usize::from(m_start == m_end);
                    return Ok(Some(output.len() + expanded.len() + step));
                }
                PatchVerdict::EditedOnly => {
                    let step = usize::from(m_start == m_end);
                    return Ok(Some(output.len() + subst.len() + step));
                }
                PatchVerdict::Declined => {
                    output.push_str(&contents[m_start..m_end]);
                    line_count += contents[m_start..m_end].matches('\n').count();
                    last = m_end;
                    search_from = advance_past(contents, m_start, m_end);
                }
                PatchVerdict::SkipFile => return Ok(None),
            }
        }
        if pending {
            output.push_str(&contents[last..]);
            self.save(path, &output)?;
        }
        Ok(None)
    }

    /// Ask about one patch, returning the verdict.
    ///
    /// Accepted patches are saved to disk immediately, so skipping leaves
    /// earlier accepts in place; it only stops asking about later matches.
    fn ask_about_patch<'a>(
        &mut self,
        path: &Path,
        old: &'a str,
        start_line: usize,
        end_line: usize,
        new: &'a str,
    ) -> Result<PatchVerdict> {
        terminal::clear();

        let diffs = self.diffs_to_print(old, new);
        if diffs.is_empty() {
            return Ok(PatchVerdict::Declined);
        }

        if start_line == end_line {
            println!("{}:{}", path.to_string_lossy(), start_line);
        } else {
            println!("{}:{}-{}", path.to_string_lossy(), start_line, end_line);
        }

        if let Some(ref diff_tool) = self.diff_tool {
            self.run_external_diff(old, new, diff_tool)?;
        } else {
            self.print_diff(&diffs);
        }
        let mut user_input = if self.yes_to_all {
            'y'
        } else {
            prompt(
                "Accept change (y = yes, \
                 n = no, s = skip file, e = edit, A = yes to all, E = yes+edit, q = quit)?\n",
                "ynseAEq",
                // Piped-stdin default only: an empty line resolves to 'y'.
                // The TTY path takes no default (Enter abstains), so this
                // must never be read as giving the interactive prompt one.
                Some('y'),
            )?
        };
        if user_input == 'A' {
            self.yes_to_all = true;
            user_input = 'y';
        }
        match user_input {
            'y' => {
                self.save(path, new)?;
                Ok(PatchVerdict::Applied)
            }
            'E' => {
                self.save(path, new)?;
                run_editor(path, start_line)?;
                Ok(PatchVerdict::AppliedThenEdited)
            }
            'e' => {
                self.record_change(path.to_owned());
                run_editor(path, start_line)?;
                Ok(PatchVerdict::EditedOnly)
            }
            'q' => exit(0),
            'n' => Ok(PatchVerdict::Declined),
            's' => Ok(PatchVerdict::SkipFile),
            _ => unreachable!(),
        }
    }

    fn diffs_to_print<'a>(&self, orig: &'a str, edit: &'a str) -> Vec<Change<&'a str>> {
        let diff = TextDiff::from_lines(orig, edit);
        let all_changes: Vec<_> = diff.iter_all_changes().collect();

        // Calculate the number of unchanged lines at the beginning (prefix)
        // and end (suffix) of the diff.
        fn is_same(c: &Change<&str>) -> bool {
            c.tag() == ChangeTag::Equal
        }
        let num_prefix_lines = all_changes.iter().take_while(|c| is_same(c)).count();
        let num_suffix_lines = all_changes.iter().rev().take_while(|c| is_same(c)).count();

        // If the prefix is the length of the diff then the file matched <regex>
        // but applying <subst> didn't result in any changes, there are no diffs
        // to print so we return an empty Vec.
        if all_changes.len() == num_prefix_lines {
            return vec![];
        }

        // The core diff section is between the prefix and suffix.
        let size_of_diff = all_changes.len() - num_prefix_lines - num_suffix_lines;
        let (size_of_up_context, size_of_down_context) = match self.context {
            Some(n) => (n, n),
            None => {
                let lines_to_print = context_lines(terminal::size().map(|(_w, h)| h));
                let size_of_context = lines_to_print.saturating_sub(size_of_diff);
                (
                    size_of_context / 2,
                    size_of_context / 2 + size_of_context % 2,
                )
            }
        };


        // Calculate the start and end indices to create a slice of the changes
        // that includes the core diff and the desired context.
        let start_offset = num_prefix_lines.saturating_sub(size_of_up_context);
        let end_offset = min(
            all_changes.len(),
            num_prefix_lines
                .saturating_add(size_of_diff)
                .saturating_add(size_of_down_context),
        );

        // If offsets are invalid (can happen if there's no diff), return empty.
        if start_offset >= end_offset {
            return vec![];
        }

        // Create the final vector from the calculated slice.
        let final_changes = all_changes[start_offset..end_offset].to_vec();

        // Re-add the original assertion to ensure the output length is within bounds.
        assert!(
            final_changes.len()
                <= size_of_diff
                    .saturating_add(size_of_up_context)
                    .saturating_add(size_of_down_context),
            "changeset too long: {} > {} + {} + {}",
            final_changes.len(),
            size_of_diff,
            size_of_up_context,
            size_of_down_context
        );

        final_changes
    }

    fn print_diff<'a>(&self, diffs: &[Change<&'a str>]) {
        for window in diffs.windows(2) {
            if let [cl, cr] = window {
                if cl.tag() == ChangeTag::Delete && cr.tag() == ChangeTag::Insert {
                    self.print_bolded_diff(cl.value(), cr.value());
                } else if cl.tag() == ChangeTag::Equal {
                    print!("  {}", cl.value())
                }
            }
        }
    }

    fn run_external_diff(&self, old: &str, new: &str, diff_tool: &str) -> Result<()> {
        let mut old_file = NamedTempFile::with_prefix("fastmod-old-")
            .context("Unable to create temporary file for old content")?;
        let mut new_file = NamedTempFile::with_prefix("fastmod-new-")
            .context("Unable to create temporary file for new content")?;

        old_file
            .write_all(old.as_bytes())
            .context("Unable to write old content to temporary file")?;
        new_file
            .write_all(new.as_bytes())
            .context("Unable to write new content to temporary file")?;

        old_file.flush().context("Unable to flush old temp file")?;
        new_file.flush().context("Unable to flush new temp file")?;

        let args: Vec<&str> = diff_tool.split_whitespace().collect();
        if args.is_empty() {
            anyhow::bail!("Empty diff tool command");
        }

        Command::new(args[0])
            .args(&args[1..])
            .arg(old_file.path())
            .arg(new_file.path())
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .with_context(|| format!("Unable to run diff tool: {}", diff_tool))?;

        Ok(())
    }

    fn print_bolded_diff(&self, before: &str, after: &str) {
        let diff = TextDiff::from_chars(before, after);

        fg(Color::Red);
        print!("- ");
        for op in diff.ops() {
            for change in diff.iter_changes(op) {
                match change.tag() {
                    ChangeTag::Equal => {
                        print!("{}", change.value());
                    }
                    ChangeTag::Delete => {
                        print_colored_bold(change.value(), Color::Red);
                    }
                    ChangeTag::Insert => { /* Only show deleted chars for "before" line */ }
                }
            }
        }
        reset();

        fg(Color::Green);
        print!("+ ");
        for op in diff.ops() {
            for change in diff.iter_changes(op) {
                match change.tag() {
                    ChangeTag::Equal => {
                        print!("{}", change.value());
                    }
                    ChangeTag::Insert => {
                        print_colored_bold(change.value(), Color::Green);
                    }
                    ChangeTag::Delete => { /* Only show added chars for "after" line */ }
                }
            }
        }
        reset();
    }

    fn run_interactive(
        &mut self,
        regex: &Regex,
        matcher: &RegexMatcher,
        subst: &str,
        dirs: Vec<&str>,
        file_set: Option<FileSet>,
    ) -> Result<()> {
        let walk = walk_builder_with_file_set(dirs.clone(), file_set.clone())?
            .hidden(!self.hidden)
            .parents(!self.no_ignore)
            .ignore(!self.no_ignore)
            .git_ignore(!self.no_ignore)
            .git_global(!self.no_ignore)
            .git_exclude(!self.no_ignore)
            .threads(min(12, num_cpus::get()))
            .build_parallel();
        // Bounded channel: the walker blocks once 16 matches are queued
        // (plus up to one in-flight send per walk thread and one with the
        // consumer), so a slow human at a prompt does not buffer the corpus.
        let (tx, rx) = sync_channel(16);
        let thread_matcher = matcher.clone();
        // Set on `A`-kickover so the walker stops at file boundaries instead
        // of walking the whole tree a second time while the fast pass runs.
        // `drop(rx)` alone only fails the next `send`, and threads `send`
        // only on a match — on a sparse tree they would otherwise keep
        // reading every remaining file in parallel with the fast re-walk.
        let quit = Arc::new(AtomicBool::new(false));
        let thread_quit = quit.clone();
        thread::spawn(|| {
            walk.run(move || {
                let mut searcher = make_searcher();
                let tx = tx.clone();
                let matcher = thread_matcher.clone();
                let quit = thread_quit.clone();
                Box::new(move |result| {
                    if quit.load(Ordering::Relaxed) {
                        return WalkState::Quit;
                    }
                    let dirent = match result {
                        Ok(d) => d,
                        Err(e) => {
                            eprintln!("Warning: {}", e);
                            return WalkState::Continue;
                        }
                    };
                    if let Some(file_type) = dirent.file_type() {
                        if !file_type.is_file() {
                            return WalkState::Continue;
                        }
                        let path = dirent.path();
                        if !looks_like_code(path) {
                            return WalkState::Continue;
                        }
                        if let Some(contents) =
                            file_contents_if_matches(&mut searcher, &matcher, path)
                        {
                            if tx.send((path.to_path_buf(), contents)).is_err() {
                                return WalkState::Quit;
                            }
                        }
                    }
                    WalkState::Continue
                })
            })
        });

        // We have to keep track of which paths we've visited so that
        // if the user presses A to accept all changes and we kick
        // over into run_fast(), we don't apply the regex to files the
        // user has already addressed interactively. (The user may
        // have made manual edits or declined to replace some files.)
        // Since the user is doing this interactively and we don't
        // support bookmarks, this set presumably isn't going to grow so large
        // that the memory usage becomes a concern.
        let mut visited = HashSet::default();
        while let Ok((path, contents)) = rx.recv() {
            visited.insert(path.clone());
            self.present_and_apply_patches(regex, subst, &path, contents)?;
            if self.yes_to_all {
                // Kick over into fast mode. We restart the
                // search, but we have our visited set so that
                // we won't apply changes to files the user
                // has already addressed.
                terminal::clear();
                notify_fast_mode();
                // Stop the interactive walker now: signal it first so threads
                // exit at their next file boundary (in-flight reads finish),
                // then drop `rx` so every blocked or in-flight `send` fails
                // and the walk quits instead of buffering further matches.
                // The fast pass re-walks from scratch.
                quit.store(true, Ordering::Relaxed);
                drop(rx);
                return Fastmod::run_fast_impl(
                    regex,
                    matcher,
                    subst,
                    dirs,
                    file_set,
                    self.hidden,
                    self.no_ignore,
                    self.changed_files.clone(),
                    Some(visited),
                );
            }
        }
        self.print_changed_files_if_needed();
        Ok(())
    }

    fn run_fast(
        regex: &Regex,
        matcher: &RegexMatcher,
        subst: &str,
        dirs: Vec<&str>,
        file_set: Option<FileSet>,
        hidden: bool,
        no_ignore: bool,
        print_changed_files: bool,
    ) -> Result<()> {
        Fastmod::run_fast_impl(
            regex,
            matcher,
            subst,
            dirs,
            file_set,
            hidden,
            no_ignore,
            if print_changed_files {
                Some(Vec::new())
            } else {
                None
            },
            None,
        )
    }

    fn run_fast_impl(
        regex: &Regex,
        matcher: &RegexMatcher,
        subst: &str,
        dirs: Vec<&str>,
        file_set: Option<FileSet>,
        hidden: bool,
        no_ignore: bool,
        changed_files: Option<Vec<PathBuf>>,
        visited: Option<HashSet<PathBuf>>,
    ) -> Result<()> {
        let walk = walk_builder_with_file_set(dirs, file_set)?
            .hidden(!hidden)
            .parents(!no_ignore)
            .ignore(!no_ignore)
            .git_ignore(!no_ignore)
            .git_global(!no_ignore)
            .git_exclude(!no_ignore)
            .threads(min(12, num_cpus::get()))
            .build_parallel();
        let matcher = matcher.clone();
        let visited = Arc::new(visited);
        let should_record_changed_files = changed_files.is_some();
        let changed_files = Arc::new(Mutex::new(changed_files.unwrap_or_else(Vec::new)));
        let changed_files_inner = changed_files.clone();
        walk.run(move || {
            // We have to do our own changed file tracking, so don't
            // enable it in our Fastmod instance.
            let mut fm = Fastmod::new(true, hidden, no_ignore, false, None);
            let regex = regex.clone();
            let matcher = matcher.clone();
            let subst = subst.to_string();
            let visited = visited.clone();
            let changed_files = changed_files_inner.clone();
            let mut searcher = make_searcher();
            Box::new(move |result| {
                let dirent = match result {
                    Ok(d) => d,
                    Err(e) => {
                        eprintln!("Warning: {}", e);
                        return WalkState::Continue;
                    }
                };
                if let Some(file_type) = dirent.file_type() {
                    if !file_type.is_file() {
                        return WalkState::Continue;
                    }
                    let path = dirent.path();
                    if let Some(ref visited) = *visited {
                        if visited.contains(path) {
                            return WalkState::Continue;
                        }
                    }
                    if !looks_like_code(path) {
                        return WalkState::Continue;
                    }
                    if let Some(contents) = file_contents_if_matches(&mut searcher, &matcher, path)
                    {
                        let patching_result = fm.fast_patch(&regex, &subst, path, &contents);
                        match patching_result {
                            Ok(changed_file) => {
                                if should_record_changed_files && changed_file {
                                    let mut changed_files = changed_files.lock().unwrap();
                                    changed_files.push(path.to_owned())
                                }
                            }
                            Err(error) => eprintln!("{}", display_warning(&error)),
                        }
                    }
                }
                WalkState::Continue
            })
        });
        if should_record_changed_files {
            let mut changed_files = changed_files.lock().unwrap();
            (*changed_files).sort();
            for file in &*changed_files {
                println!("{}", file.display());
            }
        }
        Ok(())
    }
}

fn fastmod() -> Result<()> {
    let Args {
        multiline,
        dir,
        file_or_dir,
        ignore_case,
        extensions,
        glob,
        hidden,
        no_ignore,
        iglob,
        accept_all,
        print_changed_files,
        fixed_strings,
        diff_tool,
        context,
        match_regex,
        subst,
    } = Args::parse();
    let had_paths = !dir.is_empty() || !file_or_dir.is_empty();
    let dir = expand_path_args(dir)?;
    let file_or_dir = expand_path_args(file_or_dir)?;
    let dirs = {
        let mut dirs: Vec<_> = dir
            .iter()
            .map(String::as_str)
            .chain(file_or_dir.iter().map(String::as_str))
            .collect();
        if dirs.is_empty() {
            ensure!(
                !had_paths,
                "path arguments expanded to nothing; refusing to search the current directory"
            );
            dirs.push(".");
        }
        dirs
    };
    let file_set = if let Some(files) = extensions {
        Some(FileSet::Extensions(files))
    } else if let Some(files) = glob {
        Some(FileSet::Glob {
            matches: files,
            case_insensitive: false,
        })
    } else {
        iglob.map(|files| FileSet::Glob {
            matches: files,
            case_insensitive: true,
        })
    };
    let regex_str = match_regex.as_str();
    let subst = subst.as_str();
    let (maybe_escaped_regex, subst) = if fixed_strings {
        (regex::escape(regex_str), subst.replace("$", "$$"))
    } else {
        (regex_str.to_string(), subst.to_string())
    };
    let regex = RegexBuilder::new(&maybe_escaped_regex)
        .case_insensitive(ignore_case)
        .multi_line(true) // match codemod behavior for ^ and $.
        .dot_matches_new_line(multiline)
        .build()
        .with_context(|| format!("Unable to make regex from {}", regex_str))?;
    if regex.is_match("") {
        let _ = prompt_reply_from_bufread(
            &mut io::stdin().lock(),
            &mut io::stderr(),
            format!(
                "Warning: your regex {:?} matches the empty string. This is probably
not what you want. Press Enter to continue anyway or Ctrl-C to quit.",
                regex,
            ),
        )?;
    }
    let matcher = RegexMatcherBuilder::new()
        .case_insensitive(ignore_case)
        .multi_line(true)
        .dot_matches_new_line(multiline)
        .build(&maybe_escaped_regex)?;

    if accept_all {
        Fastmod::run_fast(
            &regex,
            &matcher,
            &subst,
            dirs,
            file_set,
            hidden,
            no_ignore,
            print_changed_files,
        )
    } else {
        let mut fastmod = Fastmod::new(
            accept_all,
            hidden,
            no_ignore,
            print_changed_files,
            diff_tool,
        );
        fastmod.context = context;
        fastmod.run_interactive(&regex, &matcher, &subst, dirs, file_set)
    }
}

fn main() {
    if let Err(e) = fastmod() {
        eprint!("{:?}", e);
        exit(1);
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::Write;

    use tempfile::TempDir;

    use super::*;

    fn diffs_as_tuples(diffs: Vec<Change<&str>>) -> Vec<(ChangeTag, &str)> {
        diffs.iter().map(|c| (c.tag(), c.value())).collect()
    }

    #[test]
    fn test_key_abstains() {
        let no_mod = KeyModifiers::empty();
        assert!(
            key_abstains(KeyCode::Enter, no_mod),
            "Enter abstains instead of resolving to the default"
        );
        assert!(
            key_abstains(KeyCode::Char('j'), KeyModifiers::CONTROL),
            "a trailing Enter that lands while cooked arrives as Ctrl-J and abstains"
        );
        assert!(
            !key_abstains(KeyCode::Char('j'), no_mod),
            "a plain j is an ordinary key"
        );
        assert!(
            !key_abstains(KeyCode::Char('n'), no_mod),
            "answer letters still answer"
        );
    }

    #[test]
    fn test_key_action_ignores_releases_and_repeats() {
        let no_mod = KeyModifiers::empty();
        for kind in [KeyEventKind::Release, KeyEventKind::Repeat] {
            assert!(
                matches!(
                    key_action(kind, KeyCode::Char('y'), no_mod, "yneAEq"),
                    KeyAction::Abstain
                ),
                "holding a key must not mass-apply across prompts ({kind:?})"
            );
        }
        assert!(
            matches!(
                key_action(KeyEventKind::Press, KeyCode::Char('y'), no_mod, "yneAEq"),
                KeyAction::Answer('y')
            ),
            "a real press still answers"
        );
        assert!(
            matches!(
                key_action(KeyEventKind::Press, KeyCode::Enter, no_mod, "yneAEq"),
                KeyAction::Abstain
            ),
            "Enter abstains"
        );
        assert!(
            matches!(
                key_action(KeyEventKind::Press, KeyCode::Char('x'), no_mod, "yneAEq"),
                KeyAction::Reprompt
            ),
            "other keys nag and reprint"
        );
    }

    #[test]
    fn test_ctrl_c_quits_regardless_of_letters() {
        assert_eq!(
            key_to_reply(KeyCode::Char('c'), KeyModifiers::CONTROL, "yn"),
            Some('q'),
            "with SIGINT disabled, Ctrl-C is the only way out of any prompt"
        );
    }

    #[test]
    fn test_expand_path_args() {
        let dir = create_test_files(&[("files.txt", "a.txt\n\nb.txt\n")]);
        let inner = dir.path().join("files.txt");
        let outer = dir.path().join("outer.txt");
        std::fs::write(&outer, format!("@{}\nc.txt\n", inner.display()))
            .expect("should write test file");
        assert_eq!(
            expand_path_args(vec![format!("@{}", outer.display()), "plain".into()]).unwrap(),
            vec![
                inner.to_string_lossy().into_owned(),
                "c.txt".to_owned(),
                "plain".to_owned(),
            ],
            "argfiles splice one argument per line; nested @FILEs stay literal"
        );
        let cyc = dir.path().join("cyc.txt");
        std::fs::write(&cyc, format!("@{}", cyc.display())).expect("should write test file");
        assert_eq!(
            expand_path_args(vec![format!("@{}", cyc.display())]).unwrap(),
            vec![cyc.to_string_lossy().into_owned()],
            "self-referencing argfiles expand a single level and terminate"
        );
        expand_path_args(vec!["@/nonexistent".into()])
            .expect_err("missing argfile is a hard error");
    }

    #[test]
    fn test_key_to_reply() {
        let no_mod = KeyModifiers::empty();
        assert_eq!(
            key_to_reply(KeyCode::Char('n'), no_mod, "yneAEq"),
            Some('n'),
            "a single n answers without Enter"
        );
        assert_eq!(
            key_to_reply(KeyCode::Char('y'), no_mod, "yneAEq"),
            Some('y')
        );
        assert_eq!(
            key_to_reply(KeyCode::Char('A'), no_mod, "yneAEq"),
            Some('A')
        );
        assert_eq!(
            key_to_reply(KeyCode::Char('s'), no_mod, "ynseAEq"),
            Some('s'),
            "s skips the rest of the file"
        );
        assert_eq!(
            key_to_reply(KeyCode::Enter, no_mod, "yneAEq"),
            None,
            "Enter never resolves: it usually trails a letter+Enter habit"
        );
        assert_eq!(
            key_to_reply(KeyCode::Char('x'), no_mod, "yneAEq"),
            None,
            "unknown letters ask again"
        );
        assert_eq!(
            key_to_reply(KeyCode::Char('Y'), no_mod, "yneAEq"),
            None,
            "matching stays case-sensitive"
        );
        assert_eq!(key_to_reply(KeyCode::Esc, no_mod, "yneAEq"), None);
        assert_eq!(
            key_to_reply(KeyCode::Char('c'), KeyModifiers::CONTROL, "yneAEq"),
            Some('q'),
            "Ctrl-C quits since raw mode disables SIGINT"
        );
        assert_eq!(
            key_to_reply(KeyCode::Char('c'), no_mod, "yneAEq"),
            None,
            "plain c is not an answer"
        );
    }

    #[test]
    fn test_context_lines() {
        assert_eq!(context_lines(None), 5, "default height 25 leaves 5 lines");
        assert_eq!(context_lines(Some(40)), 20);
        assert_eq!(context_lines(Some(20)), 0);
        assert_eq!(
            context_lines(Some(0)),
            0,
            "short terminals show no context instead of panicking"
        );
    }

    fn create_test_files<'a>(
        names_and_contents: impl IntoIterator<Item = &'a (&'a str, &'a str)>,
    ) -> TempDir {
        let dir = TempDir::with_prefix("fastmodtest.").unwrap();
        for (name, contents) in names_and_contents {
            let path = dir.path().join(name);
            let mut file = File::create(path.clone()).unwrap();
            file.write_all(contents.as_bytes()).unwrap();
            file.sync_all().unwrap();
        }
        dir
    }

    #[test]
    fn test_diff_explicit_context() {
        let mut fm = Fastmod::new(false, false, false, false, None);
        fm.context = Some(1);
        let diffs = fm.diffs_to_print("a\nb\nfoo\nc\nd", "a\nb\nbar\nc\nd");
        assert_eq!(
            diffs_as_tuples(diffs),
            vec![
                (ChangeTag::Equal, "b\n"),
                (ChangeTag::Delete, "foo\n"),
                (ChangeTag::Insert, "bar\n"),
                (ChangeTag::Equal, "c\n"),
            ],
            "explicit context shows exactly one line above and below"
        );
        fm.context = Some(0);
        let diffs = fm.diffs_to_print("a\nb\nfoo\nc\nd", "a\nb\nbar\nc\nd");
        assert_eq!(
            diffs_as_tuples(diffs),
            vec![(ChangeTag::Delete, "foo\n"), (ChangeTag::Insert, "bar\n")],
            "zero context shows only changed lines"
        );
        fm.context = Some(usize::MAX);
        let diffs = fm.diffs_to_print("a\nb\nfoo\nc\nd", "a\nb\nbar\nc\nd");
        assert_eq!(
            diffs_as_tuples(diffs),
            vec![
                (ChangeTag::Equal, "a\n"),
                (ChangeTag::Equal, "b\n"),
                (ChangeTag::Delete, "foo\n"),
                (ChangeTag::Insert, "bar\n"),
                (ChangeTag::Equal, "c\n"),
                (ChangeTag::Equal, "d"),
            ],
            "huge context shows the whole diff without overflowing"
        );
    }

    #[test]
    fn test_diff_with_unchanged_line_in_middle() {
        let fm = Fastmod::new(false, false, false, false, None);
        let diffs = fm.diffs_to_print("foo\nbar\nbaz", "bat\nbar\nqux");

        assert_eq!(
            diffs_as_tuples(diffs),
            vec![
                (ChangeTag::Delete, "foo\n"),
                (ChangeTag::Insert, "bat\n"),
                (ChangeTag::Equal, "bar\n"),
                (ChangeTag::Delete, "baz"),
                (ChangeTag::Insert, "qux"),
            ]
        )
    }

    #[test]
    fn test_diff_no_changes() {
        let fm = Fastmod::new(false, false, false, false, None);
        let diffs = fm.diffs_to_print("foo", "foo");
        assert_eq!(diffs, vec![]);
    }

    #[test]
    fn test_zero_length_match() {
        let dir = create_test_files(&[("foo.txt", "foo")]);
        let file_path = dir.path().join("foo.txt");
        let regex = RegexBuilder::new("").multi_line(true).build().unwrap();
        let mut fm = Fastmod::new(true, false, false, false, None);
        fm.present_and_apply_patches(&regex, "x", &file_path, "foo".into())
            .unwrap();
        let contents = read_to_string(file_path).unwrap();
        assert_eq!(contents, "xfxoxo");
    }

    #[test]
    fn test_zero_length_replacement() {
        let dir = create_test_files(&[("foo.txt", "foofoo")]);
        let file_path = dir.path().join("foo.txt");
        let regex = RegexBuilder::new("foo").multi_line(true).build().unwrap();
        let mut fm = Fastmod::new(true, false, false, false, None);
        fm.present_and_apply_patches(&regex, "", &file_path, "foofoo".into())
            .unwrap();
        let contents = read_to_string(file_path).unwrap();
        assert_eq!(contents, "");
    }

    #[test]
    fn test_replacement_matches_search() {
        let dir = create_test_files(&[("foo.txt", "foo")]);
        let file_path = dir.path().join("foo.txt");
        let regex = RegexBuilder::new("foo").build().unwrap();
        let mut fm = Fastmod::new(true, false, false, false, None);
        fm.present_and_apply_patches(&regex, "foofoo", &file_path, "foo".into())
            .unwrap();
        let contents = read_to_string(file_path).unwrap();
        assert_eq!(contents, "foofoo");
    }

    #[test]
    fn test_multimatch_accept_all_content() {
        // Regression guard: 200 newline-separated (non-adjacent), unanchored
        // matches with a `$`-free subst must all apply with exact content.
        let before = "foo\n".repeat(200);
        let dir = create_test_files(&[("foo.txt", before.as_str())]);
        let file_path = dir.path().join("foo.txt");
        let regex = RegexBuilder::new("foo").multi_line(true).build().unwrap();
        let mut fm = Fastmod::new(true, false, false, false, None);
        fm.present_and_apply_patches(&regex, "bar", &file_path, before)
            .unwrap();
        let contents = read_to_string(file_path).unwrap();
        assert_eq!(contents, "bar\n".repeat(200));
    }
}
