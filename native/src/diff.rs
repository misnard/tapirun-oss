//! Unified patches must have the same bytes (and digest) as difflib.unified_diff.
//! In particular, keep the same anchors even when repeated lines admit several diffs.

use std::collections::HashMap;
use std::fmt::Write;
use std::ops::Range;

const CONTEXT: usize = 3;

struct Edit {
    old: Range<usize>,
    new: Range<usize>,
}

/// Longest contiguous match, breaking ties by earliest old line, then earliest new line.
/// A diagonal represents a fixed line offset. Only consecutive hits extend its run.
fn longest(
    a: &[&str],
    b: &[&str],
    candidates: &[&[usize]],
    old: Range<usize>,
    new: Range<usize>,
) -> (usize, usize, usize) {
    let (mut left, mut right, mut length) = (old.start, new.start, 0);
    let mut runs = vec![(0, 0); old.len() + new.len()];
    for i in old.clone() {
        let positions = candidates[i];
        let first = positions.partition_point(|&j| j < new.start);
        for &j in &positions[first..] {
            if j >= new.end {
                break;
            }
            let run = &mut runs[old.end - i + (j - new.start)];
            let count = if run.0 == i { run.1 + 1 } else { 1 };
            *run = (i + 1, count);
            if count > length {
                (left, right, length) = (i + 1 - count, j + 1 - count, count);
            }
        }
    }

    // Popular lines can extend a match, including an empty one at the start.
    while left > old.start && right > new.start && a[left - 1] == b[right - 1] {
        left -= 1;
        right -= 1;
        length += 1;
    }
    while left + length < old.end
        && right + length < new.end
        && a[left + length] == b[right + length]
    {
        length += 1;
    }
    (left, right, length)
}

fn edits(a: &[&str], b: &[&str]) -> Vec<Edit> {
    let mut index: HashMap<&str, Vec<usize>> = HashMap::new();
    for (j, &line) in b.iter().enumerate() {
        index.entry(line).or_default().push(j);
    }
    // SequenceMatcher's autojunk threshold is based on the entire second file.
    if b.len() >= 200 {
        index.retain(|_, positions| positions.len() <= b.len() / 100 + 1);
    }
    let candidates: Vec<&[usize]> = a
        .iter()
        .map(|line| index.get(line).map_or(&[][..], Vec::as_slice))
        .collect();

    // Split around each match. Process the left part first, avoiding recursion
    // even for inputs with a large number of isolated changes.
    let mut pending = vec![(0..a.len(), 0..b.len())];
    let mut changes = Vec::new();
    while let Some((old, new)) = pending.pop() {
        if old.is_empty() || new.is_empty() {
            changes.push(Edit { old, new });
            continue;
        }
        let (i, j, size) = longest(a, b, &candidates, old.clone(), new.clone());
        if size == 0 {
            changes.push(Edit { old, new });
            continue;
        }
        if i + size < old.end || j + size < new.end {
            pending.push((i + size..old.end, j + size..new.end));
        }
        if i > old.start || j > new.start {
            pending.push((old.start..i, new.start..j));
        }
    }
    changes
}

fn location(start: usize, end: usize) -> String {
    match end - start {
        0 => format!("{start},0"),
        1 => (start + 1).to_string(),
        count => format!("{},{count}", start + 1),
    }
}

fn lines(out: &mut String, prefix: char, lines: &[&str]) {
    for line in lines {
        out.push(prefix);
        out.push_str(line);
        if !line.ends_with('\n') {
            out.push_str("\n\\ No newline at end of file\n");
        }
    }
}

pub fn unified(path: &str, old: &str, new: &str) -> String {
    if old == new {
        return String::new();
    }
    // A CR, Unicode line separator or vertical tab can be part of a literal.
    let a: Vec<_> = old.split_inclusive('\n').collect();
    let b: Vec<_> = new.split_inclusive('\n').collect();
    let changes = edits(&a, &b);
    let mut out = format!("--- a/{path}\n+++ b/{path}\n");
    for group in changes.chunk_by(|x, y| y.old.start - x.old.end <= 2 * CONTEXT) {
        let first = &group[0];
        let last = &group[group.len() - 1];
        let from = first.old.start.saturating_sub(CONTEXT);
        let to = (last.old.end + CONTEXT).min(a.len());
        let target_from = first.new.start.saturating_sub(CONTEXT);
        let target_to = (last.new.end + CONTEXT).min(b.len());
        writeln!(
            out,
            "@@ -{} +{} @@",
            location(from, to),
            location(target_from, target_to)
        )
        .unwrap();
        let mut cursor = from;
        for edit in group {
            lines(&mut out, ' ', &a[cursor..edit.old.start]);
            lines(&mut out, '-', &a[edit.old.clone()]);
            lines(&mut out, '+', &b[edit.new.clone()]);
            cursor = edit.old.end;
        }
        lines(&mut out, ' ', &a[cursor..to]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_and_missing_final_lf() {
        assert_eq!(unified("x", "", ""), "");
        assert_eq!(
            unified("x", "", "é"),
            "--- a/x\n+++ b/x\n@@ -0,0 +1 @@\n+é\n\\ No newline at end of file\n"
        );
        assert_eq!(
            unified("x", "é\r\n", ""),
            "--- a/x\n+++ b/x\n@@ -1 +0,0 @@\n-é\r\n"
        );
    }

    #[test]
    fn earliest_match_wins_a_tie() {
        assert_eq!(
            unified("x", "a\nb\n", "b\na\n"),
            "--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n+b\n a\n-b\n"
        );
    }

    #[test]
    fn popular_lines_extend_but_do_not_anchor() {
        for n in [199, 200] {
            let mut a = vec!["x"; n];
            let mut b = a.clone();
            a[1] = "old";
            b[1] = "new";
            let changes = edits(&a, &b);
            assert_eq!(changes.len(), 1);
            let end = if n == 199 { 2 } else { n };
            assert_eq!(changes[0].old, 1..end);
            assert_eq!(changes[0].new, 1..end);
        }
    }
}
