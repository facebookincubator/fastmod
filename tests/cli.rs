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

use std::fs::File;
use std::fs::read_to_string;
use std::io::Write;

use assert_cmd::Command;
use tempfile::TempDir;

fn fastmod_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_fastmod"))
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
fn test_simple_replace_all() {
    let dir = create_test_files(&[("file1.c", "foo\nfoo blah foo")]);
    fastmod_cmd()
        .args([
            "foo",
            "bar",
            "--accept-all",
            "--dir",
            dir.path().to_str().unwrap(),
        ])
        .assert()
        .success();
    let contents = read_to_string(dir.path().join("file1.c")).unwrap();
    assert_eq!(contents, "bar\nbar blah bar");
}

#[test]
fn test_glob_matches() {
    let dir = create_test_files(&[
        ("f1.txt", "some awesome text"),
        ("f2.TXT", "some more awesome text"),
        ("skip.rs", "i should be skipped but i am still awesome"),
    ]);

    fastmod_cmd()
        .args([
            "awesome",
            "great",
            "--accept-all",
            "--iglob",
            "*.txt",
            "--dir",
            dir.path().to_str().unwrap(),
        ])
        .assert()
        .success();

    let lower_translated = read_to_string(dir.path().join("f1.txt")).unwrap();
    let upper_translated = read_to_string(dir.path().join("f2.TXT")).unwrap();
    let skipped_translated = read_to_string(dir.path().join("skip.rs")).unwrap();
    assert_eq!(lower_translated, "some great text");
    assert_eq!(upper_translated, "some more great text");
    assert_eq!(
        skipped_translated,
        "i should be skipped but i am still awesome"
    );
}

#[test]
fn test_fixed_strings() {
    let dir = create_test_files(&[("file1.txt", "foo+bar\nfoooobar")]);
    let file_path = dir.path().join("file1.txt");
    fastmod_cmd()
        .args([
            "foo+bar",
            "baz",
            "--accept-all",
            "--dir",
            dir.path().to_str().unwrap(),
            "--fixed-strings",
        ])
        .assert()
        .success();
    let contents = read_to_string(file_path).unwrap();
    assert_eq!(contents, "baz\nfoooobar");
}

#[test]
fn test_print_changed_files() {
    let dir = TempDir::with_prefix("fastmodtest.").unwrap();
    let mut expected_changed_files = Vec::new();
    for file_num in 1..6 {
        let path = dir.path().join(format!("file{}.c", file_num));
        let mut file = File::create(path.clone()).unwrap();
        file.write_all(if file_num % 2 == 0 {
            b"foo\n"
        } else {
            b"bar\n"
        })
        .unwrap();
        file.sync_all().unwrap();
        if file_num % 2 == 0 {
            expected_changed_files.push(path.as_os_str().to_string_lossy().into_owned());
        }
    }
    fastmod_cmd()
        .args([
            "foo",
            "baz",
            "--accept-all",
            "--print-changed-files",
            "--dir",
            dir.path().to_str().unwrap(),
        ])
        .assert()
        .stdout(format!("{}\n", expected_changed_files.join("\n")));
}

#[test]
fn test_empty_contents() {
    let dir = create_test_files(&[("foo.txt", "foo")]);
    fastmod_cmd()
        .args(["foo", "baz", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("n\n")
        .assert()
        .success();
}

// Leading dot meaning hidden is a Unix thing.
#[cfg(target_family = "unix")]
#[test]
fn test_hidden_files() {
    for &hidden in &[false, true] {
        let dir = create_test_files(&[(".hidden", "foo")]);
        let mut args = vec![
            "foo",
            "bar",
            "--dir",
            dir.path().to_str().unwrap(),
            "--accept-all",
        ];
        if hidden {
            args.push("--hidden");
        }

        fastmod_cmd().args(&args).assert().success();
        let file_path = dir.path().join(".hidden");
        let contents = read_to_string(file_path).unwrap();
        if hidden {
            assert_eq!(contents, "bar");
        } else {
            assert_eq!(contents, "foo");
        }
    }
}

#[test]
fn test_no_ignore_files() {
    for &no_ignore in &[false, true] {
        let dir = create_test_files(&[
            (".ignore", "ignored.txt"),
            ("ignored.txt", "original text"),
            ("not-ignored.txt", "original text"),
        ]);
        let mut args = vec![
            "original",
            "replacement",
            "--dir",
            dir.path().to_str().unwrap(),
            "--accept-all",
        ];
        if no_ignore {
            args.push("--no-ignore");
        }

        fastmod_cmd().args(&args).assert().success();

        let file_path_regular = dir.path().join("not-ignored.txt");
        let contents_regular = read_to_string(file_path_regular).unwrap();
        assert_eq!(contents_regular, "replacement text");

        let file_path_ignored = dir.path().join("ignored.txt");
        let contents_ignored = read_to_string(file_path_ignored).unwrap();
        if no_ignore {
            assert_eq!(contents_ignored, "replacement text");
        } else {
            assert_eq!(contents_ignored, "original text");
        }
    }
}

#[test]
fn test_replace_next_to_unicode_character() {
    let contents = "I have “unicodequotes”";
    let dir = create_test_files(&[("foo.txt", contents)]);
    fastmod_cmd()
        .args([
            "quotes",
            "characters",
            "--dir",
            dir.path().to_str().unwrap(),
        ])
        .write_stdin("n\n")
        .assert()
        .success();
}

#[test]
fn test_dollar_sign_in_replacement_string_with_fixed_strings() {
    let contents = "something";
    let dir = create_test_files(&[("foo.txt", contents)]);
    fastmod_cmd()
        .args([
            "-F",
            "something",
            "$foo.bar",
            "--dir",
            dir.path().to_str().unwrap(),
        ])
        .write_stdin("y\n")
        .assert()
        .success();
    let file_path = dir.path().join("foo.txt");
    let new_contents = read_to_string(file_path).unwrap();
    assert_eq!(new_contents, "$foo.bar");
}

#[test]
fn test_skip_file_keeps_earlier_accepts() {
    let dir = create_test_files(&[("foo.txt", "aaa\naaa\n")]);
    fastmod_cmd()
        .args(["aaa", "AAA", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("y\ns\n")
        .assert()
        .success();
    let new_contents = read_to_string(dir.path().join("foo.txt")).unwrap();
    assert_eq!(
        new_contents, "AAA\naaa\n",
        "accepting then skipping applies the first patch and leaves the second"
    );
}

#[test]
fn test_decline_all_leaves_file_untouched() {
    // Regression guard: declining every match changes nothing. The script
    // is deliberately longer than the match count: a short script must never
    // silently accept the tail.
    let dir = create_test_files(&[("foo.txt", "aaa\naaa\n")]);
    fastmod_cmd()
        .args(["aaa", "AAA", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("n\nn\nn\nn\n")
        .assert()
        .success();
    let new_contents = read_to_string(dir.path().join("foo.txt")).unwrap();
    assert_eq!(new_contents, "aaa\naaa\n");
}

fn prompt_count(assert: &assert_cmd::assert::Assert) -> usize {
    String::from_utf8_lossy(&assert.get_output().stdout)
        .matches("Accept change")
        .count()
}

// --- Oracle fail-first tests: each FAILS on the current per-match loop,
// --- because it re-searches a slice of the re-read file with template-length
// --- advances. The single-pass rewrite implements replace_all-on-original
// --- semantics (minus the EOF empty match).

#[test]
fn test_decline_offers_adjacent_match() {
    // Declining must offer the very next match. Today the decline advance of
    // `mat.end() + 1` skips it: 1 prompt, file unchanged.
    let dir = create_test_files(&[("foo.txt", "foofoo")]);
    let assert = fastmod_cmd()
        .args(["foo", "bar", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("n\ny\ny\ny\n")
        .assert()
        .success();
    assert_eq!(
        prompt_count(&assert),
        2,
        "declining must not skip the neighbor"
    );
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "foobar"
    );
}

#[test]
fn test_expanded_length_advance() {
    // `-F something '$foo.bar'` on adjacent content: the template (9 bytes)
    // is longer than the expansion (8 bytes). Today the offset overshoots
    // into `omething` and the second match is never offered.
    let dir = create_test_files(&[("foo.txt", "somethingsomething")]);
    let assert = fastmod_cmd()
        .args([
            "-F",
            "something",
            "$foo.bar",
            "--dir",
            dir.path().to_str().unwrap(),
        ])
        .write_stdin("y\ny\ny\n")
        .assert()
        .success();
    assert_eq!(
        prompt_count(&assert),
        2,
        "both adjacent matches are offered"
    );
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "$foo.bar$foo.bar"
    );
}

#[test]
fn test_caret_anchors_at_real_line_starts() {
    // Today the re-search runs on `&contents[offset..]`, so `^` spuriously
    // matches at a mid-line slice start: 2 prompts, `barbar`.
    let dir = create_test_files(&[("foo.txt", "foofoo")]);
    let assert = fastmod_cmd()
        .args(["^foo", "bar", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("y\ny\ny\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 1, "only the real line start matches");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "barfoo"
    );
}

#[test]
fn test_capture_expansion_advance() {
    // `(a)b` → `${1}`: the expansion (`a`) is shorter than the template
    // (`${1}`). Today the template-length advance ends the scan early.
    let dir = create_test_files(&[("foo.txt", "abab")]);
    let assert = fastmod_cmd()
        .args(["(a)b", "${1}", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("y\ny\ny\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 2, "both matches are offered");
    assert_eq!(read_to_string(dir.path().join("foo.txt")).unwrap(), "aa");
}

#[test]
fn test_dollar_at_eof_not_offered() {
    // `$` matching only at EOF with no trailing newline: today the loop
    // lands exactly on the EOF empty match (1 prompt ⇒ `abX`). The oracle
    // skips empty matches at `start == len`: 0 prompts, file unchanged.
    // (The leading newline feeds the "matches the empty string" warning,
    // which reads one stdin line before searching.)
    let dir = create_test_files(&[("foo.txt", "ab")]);
    let assert = fastmod_cmd()
        .args(["$", "X", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("\ny\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 0, "EOF empty match is not offered");
    assert_eq!(read_to_string(dir.path().join("foo.txt")).unwrap(), "ab");
}

#[test]
fn test_multibyte_boundary_guard() {
    // Length-changing replacement next to multibyte text must not panic or
    // split a character: the stale-buffer `to_char_boundary` has no second
    // buffer to be stale on anymore.
    let dir = create_test_files(&[("foo.txt", "éé")]);
    let assert = fastmod_cmd()
        .args(["é", "éé", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("y\ny\ny\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 2);
    assert_eq!(read_to_string(dir.path().join("foo.txt")).unwrap(), "éééé");
}

#[cfg(unix)]
fn write_noop_editor(dir: &tempfile::TempDir) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.path().join("noop-editor.sh");
    std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
#[cfg(unix)]
fn test_edit_resumes_without_reprompts() {
    // `n`, then `E` with an editor that changes nothing: resuming must not
    // revisit the declined match (restart-from-top would prompt 3 times).
    let dir = create_test_files(&[("foo.txt", "aaa\naaa\n")]);
    let editor = write_noop_editor(&dir);
    let assert = fastmod_cmd()
        .args(["aaa", "AAA", "--dir", dir.path().to_str().unwrap()])
        .env("EDITOR", &editor)
        .write_stdin("n\nE\ny\ny\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 2, "no match is asked twice");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "aaa\nAAA\n"
    );
}

#[test]
#[cfg(unix)]
fn test_edit_after_length_change_resume_position() {
    // Accept (length-changing), then `e` with a no-op editor: the resume
    // position is in disk coordinates — output emitted so far plus the
    // template advance — so the second match is offered exactly once.
    // (`e` applies nothing: the file keeps the first accept only.)
    let dir = create_test_files(&[("foo.txt", "aaa\naaa\n")]);
    let editor = write_noop_editor(&dir);
    let assert = fastmod_cmd()
        .args(["aaa", "AAAA", "--dir", dir.path().to_str().unwrap()])
        .env("EDITOR", &editor)
        .write_stdin("y\ne\ny\ny\n")
        .assert()
        .success();
    assert_eq!(
        prompt_count(&assert),
        2,
        "second match offered exactly once"
    );
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "AAAA\naaa\n"
    );
}

#[test]
fn test_flip_tail_noop_records_once() {
    // `(a)|(b)` -> `$1`: "b" really changes (to ""), "a" is a no-op. `A` on
    // the first prompt flips to yes-to-all; the no-op tail must not save or
    // record again, matching the old path (whose empty-diff check returned
    // before saving). The flip accept records the file exactly once.
    // (`--accept-all` no-op recording is separate pre-existing `fast_patch`
    // behavior, untouched by this diff.)
    let dir = create_test_files(&[("foo.txt", "b\na\n")]);
    let assert = fastmod_cmd()
        .args([
            "(a)|(b)",
            "$1",
            "--print-changed-files",
            "--dir",
            dir.path().to_str().unwrap(),
        ])
        .write_stdin("A\n")
        .assert()
        .success();
    assert_eq!(read_to_string(dir.path().join("foo.txt")).unwrap(), "\na\n");
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    // The diff header also names the file (with a `:line` suffix), and the
    // kickover's screen-clear escape glues to the first listing line, so
    // strip escapes and count only bare path lines: those come from the
    // changed-files listing.
    let listed = dir.path().join("foo.txt").to_string_lossy().into_owned();
    assert_eq!(
        stdout
            .lines()
            .map(|l| l.replace("\u{1b}[2J", ""))
            .filter(|l| *l == listed)
            .count(),
        1,
        "flip file reported exactly once, got: {stdout}"
    );
}

#[test]
fn test_multiline_match_header_shows_match_range() {
    // Parity with the old index_to_row_col header: the header spans the
    // MATCHED range, even when the expansion is a single line.
    let dir = create_test_files(&[("foo.txt", "foo\nbar\n")]);
    let assert = fastmod_cmd()
        .args(["foo\nbar", "baz", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("n\n")
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    let headers: Vec<String> = stdout
        .lines()
        .map(|l| l.replace("\u{1b}[2J", ""))
        .filter(|l| l.contains("foo.txt:"))
        .collect();
    assert_eq!(
        headers,
        [format!("{}:1-2", dir.path().join("foo.txt").display())],
        "multiline match shows its range, got: {stdout}"
    );
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "foo\nbar\n"
    );
}

#[test]
fn test_expansion_newlines_do_not_extend_header() {
    // Reverse parity: a single-line match keeps a single-line header, even
    // when the expansion spans lines.
    let dir = create_test_files(&[("qux.txt", "qux\n")]);
    let assert = fastmod_cmd()
        .args(["qux", "a\nb", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("n\n")
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    let headers: Vec<String> = stdout
        .lines()
        .map(|l| l.replace("\u{1b}[2J", ""))
        .filter(|l| l.contains("qux.txt:"))
        .collect();
    assert_eq!(
        headers,
        [format!("{}:1", dir.path().join("qux.txt").display())],
        "single-line match keeps its header, got: {stdout}"
    );
    assert_eq!(read_to_string(dir.path().join("qux.txt")).unwrap(), "qux\n");
}

#[test]
#[cfg(unix)]
fn test_edit_multibyte_match_offered_once() {
    // `é` is 2 bytes with a 1-byte substitution: after `e` the resume lands
    // mid-codepoint. Rounding must go forward past the match (as the old
    // `to_char_boundary` did) — rounding back re-offers the same match, and
    // every further `e` repeats the loop.
    let dir = create_test_files(&[("uni.txt", "é\n")]);
    let editor = write_noop_editor(&dir);
    let assert = fastmod_cmd()
        .args(["é", "e", "--dir", dir.path().to_str().unwrap()])
        .env("EDITOR", &editor)
        .write_stdin("e\ne\nq\n")
        .assert()
        .success();
    assert_eq!(
        prompt_count(&assert),
        1,
        "multibyte match asked exactly once"
    );
    assert_eq!(read_to_string(dir.path().join("uni.txt")).unwrap(), "é\n");
}

#[test]
#[cfg(unix)]
fn test_edit_resume_offers_straddling_match() {
    // Greedy `a.*b` on "abab": after `e` (nothing applied) the resume sits
    // inside the first match's span. The old suffix search offered the match
    // starting there; dropping it loses a prompt the user never answered.
    let dir = create_test_files(&[("foo.txt", "abab")]);
    let editor = write_noop_editor(&dir);
    let assert = fastmod_cmd()
        .args(["a.*b", "X", "--dir", dir.path().to_str().unwrap()])
        .env("EDITOR", &editor)
        .write_stdin("e\nn\n")
        .assert()
        .success();
    assert_eq!(
        prompt_count(&assert),
        2,
        "straddling match is still offered"
    );
    assert_eq!(read_to_string(dir.path().join("foo.txt")).unwrap(), "abab");
}
#[test]
fn test_silent_tail_skips_empty_after_nonempty_match() {
    // `a*` on "aab": the crate iterator yields [0,2),[3,3) and never the
    // empty match at 2, so the silent tail (after `A`) must not write an
    // extra `X` there. (The trailing empty at EOF stays skipped:
    // pre-existing carve-out, so the result is "Xb", not "XbX". The leading
    // newline answers the empty-regex guard; `A` flips to yes-to-all.)
    let dir = create_test_files(&[("foo.txt", "aab")]);
    let assert = fastmod_cmd()
        .args(["a*", "X", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("\nA\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 1, "only the first match prompts");
    assert_eq!(read_to_string(dir.path().join("foo.txt")).unwrap(), "Xb");
}

#[test]
fn test_silent_tail_applies_each_line_start_once() {
    // `(?m)^` on two lines: the silent tail applies each line start exactly
    // once — an empty match found past the cursor must still advance past
    // its char, or the next search finds it again.
    let dir = create_test_files(&[("foo.txt", "ab\ncd\n")]);
    let assert = fastmod_cmd()
        .args(["(?m)^", "// ", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("\nA\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 1, "only the first match prompts");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "// ab\n// cd\n"
    );
}

#[test]
fn test_prompted_line_starts_asked_once() {
    // Prompted half of the same rule: each line start is asked once.
    let dir = create_test_files(&[("foo.txt", "ab\ncd\n")]);
    let assert = fastmod_cmd()
        .args(["(?m)^", "// ", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("y\ny\ny\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 2, "each line start asked once");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "// ab\n// cd\n"
    );
}
fn write_noop_editor_outside() -> (tempfile::TempDir, std::path::PathBuf) {
    // The editor script must live outside the walked `--dir`: an
    // empty-matching regex would otherwise match (and clobber) it.
    let edir = tempfile::TempDir::with_prefix("fastmodeditor.").unwrap();
    let path = edir.path().join("noop-editor.sh");
    std::fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    (edir, path)
}

#[test]
#[cfg(unix)]
fn test_edit_empty_match_advances_past() {
    // `E` on the empty `$` match must step past it (the old `+1 if
    // zero-length` advance): without the step the same line end is offered
    // again and `y` would apply the replacement twice on one line.
    let dir = create_test_files(&[("foo.txt", "ab\ncd\n")]);
    let (_edir, editor) = write_noop_editor_outside();
    let assert = fastmod_cmd()
        .args(["(?m)$", "X", "--dir", dir.path().to_str().unwrap()])
        .env("EDITOR", &editor)
        .write_stdin("\nE\nn\nn\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 2, "no line end asked twice");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "abX\ncd\n"
    );
}

#[test]
#[cfg(unix)]
fn test_edit_empty_match_xstar_advances_past() {
    // Same rule for `E` on `x*`: after handling the empty match before `a`,
    // the resume moves on instead of re-offering the same spot.
    let dir = create_test_files(&[("foo.txt", "ab")]);
    let (_edir, editor) = write_noop_editor_outside();
    let assert = fastmod_cmd()
        .args(["x*", "-", "--dir", dir.path().to_str().unwrap()])
        .env("EDITOR", &editor)
        .write_stdin("\nE\nn\nn\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 2, "same spot not asked twice");
    assert_eq!(read_to_string(dir.path().join("foo.txt")).unwrap(), "-ab");
}

#[test]
#[cfg(unix)]
fn test_edit_only_empty_match_advances_past() {
    // And for `e`: the resume steps past the handled empty match instead
    // of offering the same position again.
    let dir = create_test_files(&[("foo.txt", "ab")]);
    let (_edir, editor) = write_noop_editor_outside();
    let assert = fastmod_cmd()
        .args(["x*", "-", "--dir", dir.path().to_str().unwrap()])
        .env("EDITOR", &editor)
        .write_stdin("\ne\nn\nn\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 1, "same spot not asked twice");
    assert_eq!(read_to_string(dir.path().join("foo.txt")).unwrap(), "ab");
}
// --- Task 2: bounded walker channel guards (all piped stdin; the walk order
// --- is nondeterministic, so these assert counts and final state, never order).

#[test]
fn test_kickover_to_fast_mode_changes_every_file() {
    // `y` answers the first file's prompt, `A` flips to yes-to-all on the
    // next: the run must kick over into fast mode, change every file, and
    // exit cleanly. Passes with or without the bounded channel; it pins the
    // kickover contract the channel change must preserve.
    let names: Vec<String> = (0..40).map(|i| format!("kick{i}.txt")).collect();
    let pairs: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "aaa\n")).collect();
    let dir = create_test_files(pairs.iter());
    fastmod_cmd()
        .args(["aaa", "AAA", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("y\nA\n")
        .assert()
        .success();
    for name in &names {
        assert_eq!(
            read_to_string(dir.path().join(name)).unwrap(),
            "AAA\n",
            "{name} changed by the kickover"
        );
    }
}

#[test]
fn test_quit_after_two_answers_changes_two_files() {
    // `q` exits the process mid-walk: exactly the two answered files change.
    let names: Vec<String> = (0..5).map(|i| format!("quit{i}.txt")).collect();
    let pairs: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "aaa\n")).collect();
    let dir = create_test_files(pairs.iter());
    fastmod_cmd()
        .args(["aaa", "AAA", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("y\ny\nq\n")
        .assert()
        .success();
    let changed = names
        .iter()
        .filter(|n| read_to_string(dir.path().join(n)).unwrap() == "AAA\n")
        .count();
    assert_eq!(changed, 2, "exactly the two answered files change");
}

// --- E2E follow-up: real-edit editors, hostile inputs, accept-all oracle.
// --- (Distilled from a differential old-vs-new battery: every behavior
// --- below was checked against the pre-rewrite binary. Cases where the old
// --- code crashed or skipped matches are pinned here as regressions.)

fn write_editor_outside(body: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    // Editor scripts live outside the walked `--dir`: an empty-matching
    // regex would otherwise match (and clobber) the script itself.
    let edir = tempfile::TempDir::with_prefix("fastmodeditor.").unwrap();
    let path = edir.path().join("editor.sh");
    std::fs::write(&path, body).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    (edir, path)
}

#[test]
#[cfg(unix)]
fn test_edit_applies_then_real_edit_resumes() {
    // `E` applies the patch, then the editor appends a line: the resumed
    // pass sees the edited file and offers nothing more.
    let dir = create_test_files(&[("foo.txt", "aaa\n")]);
    let (_edir, editor) = write_editor_outside("#!/bin/sh\nprintf 'EDITED\\n' >> \"$2\"\n");
    let assert = fastmod_cmd()
        .args(["aaa", "AAA", "--dir", dir.path().to_str().unwrap()])
        .env("EDITOR", &editor)
        .write_stdin("E\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 1, "one prompt, then done");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "AAA\nEDITED\n"
    );
}

#[test]
#[cfg(unix)]
fn test_edit_only_real_edit_resumes() {
    // `e` applies nothing; the editor's appended line is still there after
    // the resume, and the original match is not offered again.
    let dir = create_test_files(&[("foo.txt", "aaa\n")]);
    let (_edir, editor) = write_editor_outside("#!/bin/sh\nprintf 'EDITED\\n' >> \"$2\"\n");
    let assert = fastmod_cmd()
        .args(["aaa", "AAA", "--dir", dir.path().to_str().unwrap()])
        .env("EDITOR", &editor)
        .write_stdin("e\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 1, "one prompt, then done");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "aaa\nEDITED\n"
    );
}

#[test]
#[cfg(unix)]
fn test_edit_then_wipe_terminates() {
    // The editor may replace the whole file: stale resume coordinates are
    // clamped and the run still terminates.
    let dir = create_test_files(&[("foo.txt", "aaa\n")]);
    let (_edir, editor) = write_editor_outside("#!/bin/sh\nprintf 'zzz\\n' > \"$2\"\n");
    let assert = fastmod_cmd()
        .args(["aaa", "AAA", "--dir", dir.path().to_str().unwrap()])
        .env("EDITOR", &editor)
        .write_stdin("E\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 1, "one prompt, then done");
    assert_eq!(read_to_string(dir.path().join("foo.txt")).unwrap(), "zzz\n");
}

#[test]
#[cfg(unix)]
fn test_failing_editor_keeps_applied_change() {
    // A failing editor does not roll back the applied patch: `run_editor`
    // only reports spawn/wait errors, so the run continues past it.
    let dir = create_test_files(&[("foo.txt", "aaa\n")]);
    let (_edir, editor) = write_editor_outside("#!/bin/sh\nexit 3\n");
    let assert = fastmod_cmd()
        .args(["aaa", "AAA", "--dir", dir.path().to_str().unwrap()])
        .env("EDITOR", &editor)
        .write_stdin("E\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 1, "one prompt, then done");
    assert_eq!(read_to_string(dir.path().join("foo.txt")).unwrap(), "AAA\n");
}

#[test]
fn test_invalid_utf8_file_skipped_cleanly() {
    // A file that is not valid UTF-8 is skipped with a warning, not an
    // error: the run succeeds and the file is untouched.
    let dir = create_test_files(&[("foo.txt", "placeholder")]);
    std::fs::write(dir.path().join("foo.txt"), b"ab\xff\xfe\n").unwrap();
    let assert = fastmod_cmd()
        .args(["ab", "AB", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("y\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 0, "no prompt for an unreadable file");
    assert_eq!(
        std::fs::read(dir.path().join("foo.txt")).unwrap(),
        b"ab\xff\xfe\n"
    );
}

#[test]
fn test_nullable_pattern_on_multibyte_text() {
    // Old code panicked here (`byte index is not a char boundary`): `a*`
    // on "\né" must terminate with every position handled exactly once.
    let dir = create_test_files(&[("foo.txt", "\né")]);
    let assert = fastmod_cmd()
        .args(["a*", "ab", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("\nA\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 1, "first prompt flips to yes-to-all");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "ab\nabé"
    );
}

#[test]
fn test_dot_replaces_every_char_of_multibyte_text() {
    // Old code silently skipped the char after a multibyte accept
    // (`éabé` -> `XaXX`); every char must be replaced.
    let dir = create_test_files(&[("foo.txt", "éabé\n")]);
    let assert = fastmod_cmd()
        .args([".", "X", "--dir", dir.path().to_str().unwrap()])
        .write_stdin("y\ny\ny\ny\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 4, "one prompt per char");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "XXXX\n"
    );
}

fn xorshift(state: &mut u64) -> u64 {
    // Deterministic PRNG for the oracle below: same cases every run, no deps.
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[test]
fn test_interactive_matches_accept_all_oracle() {
    // Accept-everything interactively (y-per-prompt or `A`) must equal
    // `--accept-all`, except the pinned EOF carve-out: the interactive loop
    // never applies an empty match at end-of-file, while `replace_all` does.
    let pats = [
        "a", "b", "ab", "aa", "a*", "a+", "a?", "x*", ".", "[ab]+", "a|b", "(?m)^", "(?m)$",
        "a{2}", "b*",
    ];
    let substs = ["X", "", "-", "ab"];
    let pieces = ["a", "b", "\n", " ", "é"];
    let mut rng = 0x9E3779B97F4A7C15u64;
    for _ in 0..48 {
        let len = (xorshift(&mut rng) % 15) as usize;
        let mut content = String::new();
        for _ in 0..len {
            content.push_str(pieces[(xorshift(&mut rng) % 5) as usize]);
        }
        if !content.is_empty() && !content.ends_with('\n') && xorshift(&mut rng) % 10 < 7 {
            content.push('\n');
        }
        let pat = pats[(xorshift(&mut rng) % pats.len() as u64) as usize];
        let subst = substs[(xorshift(&mut rng) % substs.len() as u64) as usize];
        let re = regex::RegexBuilder::new(pat)
            .multi_line(true)
            .build()
            .unwrap();
        let guard = if re.find("").is_some() { "\n" } else { "" };
        let stdin = if xorshift(&mut rng).is_multiple_of(2) {
            "y\n".repeat(64)
        } else {
            "A\n".to_string()
        };
        let interactive = create_test_files(&[("m.txt", content.as_str())]);
        fastmod_cmd()
            .args([pat, subst, "--dir", interactive.path().to_str().unwrap()])
            .write_stdin(format!("{guard}{stdin}"))
            .assert()
            .success();
        let got = read_to_string(interactive.path().join("m.txt")).unwrap();
        let reference = create_test_files(&[("m.txt", content.as_str())]);
        fastmod_cmd()
            .args([
                pat,
                subst,
                "--dir",
                reference.path().to_str().unwrap(),
                "--accept-all",
            ])
            .write_stdin(guard)
            .assert()
            .success();
        let want = read_to_string(reference.path().join("m.txt")).unwrap();
        if got == want {
            continue;
        }
        // The only allowed difference is the EOF carve-out: expand the
        // substitution on the empty match at end-of-file and require the
        // accept-all output to be exactly the interactive output plus that.
        let eof = re.captures_at(&content, content.len()).map(|caps| {
            let mut expanded = String::new();
            caps.expand(subst, &mut expanded);
            expanded
        });
        assert_eq!(
            Some(want),
            eof.map(|suffix| format!("{got}{suffix}")),
            "pat {pat:?} subst {subst:?} on {content:?}: interactive result must \
             equal --accept-all, modulo the EOF empty match"
        );
    }
}

#[test]
fn test_accept_all_twice_reports_nothing_second_time() {
    // Idempotence observable through `--print-changed-files`: the first
    // accept-all run lists the file, the second lists nothing.
    let dir = create_test_files(&[("foo.txt", "aaa\n")]);
    let dir_s = dir.path().to_str().unwrap();
    let first = fastmod_cmd()
        .args([
            "aaa",
            "AAA",
            "--dir",
            dir_s,
            "--accept-all",
            "--print-changed-files",
        ])
        .assert()
        .success();
    assert!(
        String::from_utf8_lossy(&first.get_output().stdout).contains("foo.txt"),
        "first run reports the changed file"
    );
    let second = fastmod_cmd()
        .args([
            "aaa",
            "AAA",
            "--dir",
            dir_s,
            "--accept-all",
            "--print-changed-files",
        ])
        .assert()
        .success();
    assert!(
        !String::from_utf8_lossy(&second.get_output().stdout).contains("foo.txt"),
        "second run reports nothing"
    );
}

#[test]
#[cfg(unix)]
fn test_edit_only_long_template_offers_every_match() {
    // `e` applies nothing, so a template longer than the match must not push
    // the resume past matches that were never offered.
    let dir = create_test_files(&[("foo.txt", "foo(foo, foo)\n")]);
    let (_edir, editor) = write_noop_editor_outside();
    let assert = fastmod_cmd()
        .args([
            "foo",
            "a_much_longer_name",
            "--dir",
            dir.path().to_str().unwrap(),
        ])
        .env("EDITOR", &editor)
        .write_stdin("e\nn\nn\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 3, "every match is offered once");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "foo(foo, foo)\n"
    );
}

#[test]
#[cfg(unix)]
fn test_edit_that_shortens_text_offers_every_match() {
    // The user types a name shorter than the template, over the match (`e`)
    // or over the applied replacement (`E`): the text after it moves left, and
    // its matches must still be offered.
    for answer in ["e", "E"] {
        let dir = create_test_files(&[("foo.txt", "foo(foo, foo)\n")]);
        let (_edir, editor) = write_editor_outside("#!/bin/sh\nprintf 'x(foo, foo)\\n' > \"$2\"\n");
        let assert = fastmod_cmd()
            .args([
                "foo",
                "a_much_longer_name",
                "--dir",
                dir.path().to_str().unwrap(),
            ])
            .env("EDITOR", &editor)
            .write_stdin(format!("{answer}\ny\nn\n"))
            .assert()
            .success();
        assert_eq!(prompt_count(&assert), 3, "{answer}: every match is offered");
        assert_eq!(
            read_to_string(dir.path().join("foo.txt")).unwrap(),
            "x(a_much_longer_name, foo)\n"
        );
    }
}

#[test]
#[cfg(unix)]
fn test_edit_only_hand_applied_replacement_not_offered() {
    // The user types the replacement by hand, and it contains the pattern:
    // the resume must not go back into that text, or `y` would replace it
    // again.
    let dir = create_test_files(&[("foo.txt", "foo(foo)\n")]);
    let (_edir, editor) = write_editor_outside("#!/bin/sh\nprintf 'my_new_foo(foo)\\n' > \"$2\"\n");
    let assert = fastmod_cmd()
        .args(["foo", "my_new_foo", "--dir", dir.path().to_str().unwrap()])
        .env("EDITOR", &editor)
        .write_stdin("e\ny\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 2, "typed replacement is not offered");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "my_new_foo(my_new_foo)\n"
    );
}

#[test]
#[cfg(unix)]
fn test_edit_only_hand_applied_replacement_with_added_final_newline() {
    // As above, in a file with no final newline, to which the editor (vim,
    // for example) adds one.
    let dir = create_test_files(&[("foo.txt", "foo(foo)")]);
    let (_edir, editor) = write_editor_outside("#!/bin/sh\nprintf 'my_new_foo(foo)\\n' > \"$2\"\n");
    let assert = fastmod_cmd()
        .args(["foo", "my_new_foo", "--dir", dir.path().to_str().unwrap()])
        .env("EDITOR", &editor)
        .write_stdin("e\ny\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 2, "typed replacement is not offered");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "my_new_foo(my_new_foo)\n"
    );
}

#[test]
#[cfg(unix)]
fn test_edit_only_added_final_newline_not_offered() {
    // The editor adds the missing final newline, and the pattern matches a
    // newline: the added one is not in the original text, so it gets no prompt.
    let dir = create_test_files(&[("foo.txt", "a\nb")]);
    let (_edir, editor) = write_editor_outside("#!/bin/sh\nprintf 'a\\nb\\n' > \"$2\"\n");
    let assert = fastmod_cmd()
        .args([
            "[ \\t]*\\n",
            " // end\n",
            "--dir",
            dir.path().to_str().unwrap(),
        ])
        .env("EDITOR", &editor)
        .write_stdin("e\ny\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 1, "added newline is not offered");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "a\nb\n"
    );
}

#[test]
#[cfg(unix)]
fn test_edit_only_declined_match_not_offered_again() {
    // `n`, then `e` with a line added above and one below: the resume must
    // not go back to the declined match. `foo3` gets no prompt here, because
    // with the end of the file changed the resume cannot tell where it is.
    let dir = create_test_files(&[("foo.txt", "foo1 foo2 foo3\n")]);
    let (_edir, editor) =
        write_editor_outside("#!/bin/sh\nprintf 'use xyz;\\nfoo1 foo2 foo3\\nz\\n' > \"$2\"\n");
    let assert = fastmod_cmd()
        .args([
            "foo",
            "a_much_longer_name",
            "--dir",
            dir.path().to_str().unwrap(),
        ])
        .env("EDITOR", &editor)
        .write_stdin("n\ne\ny\ny\ny\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 2, "declined match is not offered");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "use xyz;\nfoo1 foo2 foo3\nz\n"
    );
}

#[test]
#[cfg(unix)]
fn test_edit_that_empties_replaced_empty_match_offers_next_line() {
    // `E` on an empty match, and the user deletes the applied text: the next
    // line start is offered, the handled one is not.
    let dir = create_test_files(&[("foo.txt", "ab\ncd\n")]);
    let (_edir, editor) = write_editor_outside("#!/bin/sh\nprintf 'ab\\ncd\\n' > \"$2\"\n");
    let assert = fastmod_cmd()
        .args(["(?m)^", "// ", "--dir", dir.path().to_str().unwrap()])
        .env("EDITOR", &editor)
        .write_stdin("\nE\ny\nn\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 2, "every line start is offered once");
    assert_eq!(
        read_to_string(dir.path().join("foo.txt")).unwrap(),
        "ab\n// cd\n"
    );
}

#[test]
#[cfg(unix)]
fn test_edit_only_twice_hand_applied_replacement_not_offered() {
    // `n`, then `e` with a line added above and the replacement typed by hand:
    // the resume goes back to the declined match. A second `e` there must not
    // offer the typed text.
    let dir = create_test_files(&[("foo.txt", "foo1 foo2\n")]);
    let edited = "a new line above the match\nfoo1 foo_with_a_long_name2\n";
    let (_edir, editor) = write_editor_outside(&format!("#!/bin/sh\nprintf '{edited}' > \"$2\"\n"));
    let assert = fastmod_cmd()
        .args([
            "foo",
            "foo_with_a_long_name",
            "--dir",
            dir.path().to_str().unwrap(),
        ])
        .env("EDITOR", &editor)
        .write_stdin("n\ne\ne\ny\n")
        .assert()
        .success();
    assert_eq!(prompt_count(&assert), 3, "typed replacement is not offered");
    assert_eq!(read_to_string(dir.path().join("foo.txt")).unwrap(), edited);
}

#[test]
#[cfg(unix)]
fn test_edit_does_not_offer_empty_match_after_handled_match() {
    // `a*` also matches the empty text right after `aa`. A pass with no edit
    // never offers that, so an edit of the `aa` match must not offer it either.
    for (answer, script, expected) in [
        ("e", "#!/bin/sh\n", "aab"),
        ("E", "#!/bin/sh\nprintf 'b' > \"$2\"\n", "b"),
    ] {
        let dir = create_test_files(&[("foo.txt", "aab")]);
        let (_edir, editor) = write_editor_outside(script);
        let assert = fastmod_cmd()
            .args(["a*", "XXXX", "--dir", dir.path().to_str().unwrap()])
            .env("EDITOR", &editor)
            .write_stdin(format!("\n{answer}\ny\n"))
            .assert()
            .success();
        assert_eq!(prompt_count(&assert), 1, "{answer}: one prompt, then done");
        assert_eq!(
            read_to_string(dir.path().join("foo.txt")).unwrap(),
            expected
        );
    }
}
