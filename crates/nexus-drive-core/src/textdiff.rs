//! 按行比较两段文本（Myers 差异算法），输出带上下文的改动块，和 `diff -u` 的块一样。
//!
//! 只处理文本：调用方先用 [`is_text`] 判断，二进制内容只报告「不同」。

/// 改动块的一行：' ' 两边都有，'-' 只在旧的里，'+' 只在新的里。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub tag: char,
    pub text: String,
}

/// 一个改动块：旧文本从第 `old_start` 行起 `old_lines` 行，新文本从第 `new_start` 行起 `new_lines` 行（行号从 1 数；
/// 一边没有行时它的起始行号是它前面那一行，和 `diff -u` 相同）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hunk {
    pub old_start: u32,
    pub old_lines: u32,
    pub new_start: u32,
    pub new_lines: u32,
    pub lines: Vec<Line>,
}

/// 比较的结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TextDiff {
    Same,
    Hunks(Vec<Hunk>),
    /// 改动太多（编辑距离超过 `max_edits`）：不逐行列出。
    TooManyChanges,
}

/// 看起来是文本：UTF-8，且没有 NUL。
pub fn is_text(bytes: &[u8]) -> bool {
    !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok()
}

fn split_lines(s: &str) -> Vec<&str> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut v: Vec<&str> = s.split_inclusive('\n').collect();
    // 统一去掉行尾换行，免得最后一行有没有换行被当成改动以外的差别。
    for l in &mut v {
        *l = l.strip_suffix('\n').unwrap_or(l);
    }
    v
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Keep,
    Del,
    Add,
}

/// Myers 最短编辑脚本。超过 `max_edits` 次增删时返回 `None`。
fn edit_script(a: &[&str], b: &[&str], max_edits: usize) -> Option<Vec<Op>> {
    let (n, m) = (a.len() as isize, b.len() as isize);
    let max = (n + m).min(max_edits as isize);
    let off = max + 1;
    let mut v = vec![0isize; (2 * max + 3) as usize];
    let mut trace: Vec<Vec<isize>> = Vec::new();
    let mut found = None;
    'outer: for d in 0..=max {
        trace.push(v.clone());
        let mut k = -d;
        while k <= d {
            let idx = (k + off) as usize;
            let mut x = if k == -d || (k != d && v[idx - 1] < v[idx + 1]) { v[idx + 1] } else { v[idx - 1] + 1 };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
            }
            v[idx] = x;
            if x >= n && y >= m {
                found = Some(d);
                break 'outer;
            }
            k += 2;
        }
    }
    let d_end = found?;
    // 回溯：trace[d] 是第 d 步开始前的 V。
    let mut ops = Vec::new();
    let (mut x, mut y) = (n, m);
    for d in (1..=d_end).rev() {
        let v = &trace[d as usize];
        let k = x - y;
        let idx = (k + off) as usize;
        let down = k == -d || (k != d && v[idx - 1] < v[idx + 1]);
        let prev_k = if down { k + 1 } else { k - 1 };
        let prev_x = v[(prev_k + off) as usize];
        let prev_y = prev_x - prev_k;
        while x > prev_x && y > prev_y {
            ops.push(Op::Keep);
            x -= 1;
            y -= 1;
        }
        ops.push(if down { Op::Add } else { Op::Del });
        x = prev_x;
        y = prev_y;
    }
    while x > 0 && y > 0 {
        ops.push(Op::Keep);
        x -= 1;
        y -= 1;
    }
    ops.reverse();
    Some(ops)
}

/// 比较 `old` 和 `new`，每个改动块前后带 `context` 行上下文。
pub fn diff(old: &str, new: &str, context: usize, max_edits: usize) -> TextDiff {
    if old == new {
        return TextDiff::Same;
    }
    let (a, b) = (split_lines(old), split_lines(new));
    if a == b {
        // 只差在最后一行有没有换行。
        let lines = vec![
            Line { tag: '-', text: a.last().map_or(String::new(), |s| s.to_string()) },
            Line { tag: '+', text: b.last().map_or(String::new(), |s| s.to_string()) },
        ];
        let at = a.len().max(1) as u32;
        return TextDiff::Hunks(vec![Hunk { old_start: at, old_lines: 1, new_start: at, new_lines: 1, lines }]);
    }
    let Some(ops) = edit_script(&a, &b, max_edits) else { return TextDiff::TooManyChanges };
    // 每个操作对应的（旧行号，新行号），从 0 数。
    let mut rows = Vec::with_capacity(ops.len());
    let (mut i, mut j) = (0usize, 0usize);
    for op in &ops {
        rows.push((*op, i, j));
        match op {
            Op::Keep => {
                i += 1;
                j += 1;
            }
            Op::Del => i += 1,
            Op::Add => j += 1,
        }
    }
    let changed: Vec<usize> = rows.iter().enumerate().filter(|(_, r)| r.0 != Op::Keep).map(|(k, _)| k).collect();
    let mut hunks = Vec::new();
    let mut c = 0;
    while c < changed.len() {
        let start = changed[c].saturating_sub(context);
        let mut end = changed[c];
        // 相邻改动之间的相同行不超过 2 * context 时并成一个块。
        while c + 1 < changed.len() && changed[c + 1] - end <= 2 * context + 1 {
            c += 1;
            end = changed[c];
        }
        let end = (end + context + 1).min(rows.len());
        let mut h = Hunk { old_start: 0, old_lines: 0, new_start: 0, new_lines: 0, lines: Vec::new() };
        let (_, oi, nj) = rows[start];
        for &(op, i, j) in &rows[start..end] {
            match op {
                Op::Keep => {
                    h.old_lines += 1;
                    h.new_lines += 1;
                    h.lines.push(Line { tag: ' ', text: a[i].to_string() });
                }
                Op::Del => {
                    h.old_lines += 1;
                    h.lines.push(Line { tag: '-', text: a[i].to_string() });
                }
                Op::Add => {
                    h.new_lines += 1;
                    h.lines.push(Line { tag: '+', text: b[j].to_string() });
                }
            }
        }
        h.old_start = if h.old_lines == 0 { oi as u32 } else { oi as u32 + 1 };
        h.new_start = if h.new_lines == 0 { nj as u32 } else { nj as u32 + 1 };
        hunks.push(h);
        c += 1;
    }
    TextDiff::Hunks(hunks)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(old: &str, hunks: &[Hunk]) -> Vec<String> {
        // 用改动块把旧文本改成新文本，验证块是对的。
        let a = split_lines(old);
        let mut out = Vec::new();
        let mut i = 0usize;
        for h in hunks {
            let start = if h.old_lines == 0 { h.old_start as usize } else { h.old_start as usize - 1 };
            while i < start {
                out.push(a[i].to_string());
                i += 1;
            }
            for l in &h.lines {
                match l.tag {
                    ' ' => {
                        assert_eq!(a[i], l.text);
                        out.push(l.text.clone());
                        i += 1;
                    }
                    '-' => {
                        assert_eq!(a[i], l.text);
                        i += 1;
                    }
                    _ => out.push(l.text.clone()),
                }
            }
        }
        out.extend(a[i..].iter().map(|s| s.to_string()));
        out
    }

    // covers: R211
    #[test]
    fn hunks_rebuild_the_new_text() {
        let cases = [
            ("a\nb\nc\n", "a\nB\nc\n"),
            ("", "x\ny\n"),
            ("x\ny\n", ""),
            ("1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n", "1\n2\nthree\n4\n5\n6\n7\n8\n9\nten\n11\n12\n13\n"),
            ("same\nlines\n", "inserted\nsame\nlines\n"),
            ("a\nb\nc\nd\n", "d\nc\nb\na\n"),
        ];
        for (old, new) in cases {
            match diff(old, new, 3, 10_000) {
                TextDiff::Hunks(h) => assert_eq!(apply(old, &h), split_lines(new), "{old:?} -> {new:?}：{h:?}"),
                other => panic!("{old:?} -> {new:?}：{other:?}"),
            }
        }
        assert_eq!(diff("a\n", "a\n", 3, 10), TextDiff::Same);
    }

    // covers: R211
    #[test]
    fn hunk_headers_match_diff_u() {
        let TextDiff::Hunks(h) = diff("a\nb\nc\n", "a\nB\nc\n", 3, 100) else { panic!() };
        assert_eq!((h[0].old_start, h[0].old_lines, h[0].new_start, h[0].new_lines), (1, 3, 1, 3));
        let tags: String = h[0].lines.iter().map(|l| l.tag).collect();
        assert_eq!(tags, " -+ ");
        // 相距很远的两处改动分成两个块。
        let old: String = (1..=30).map(|i| format!("{i}\n")).collect();
        let new: String = (1..=30)
            .map(|i| match i {
                2 => "two\n".to_string(),
                28 => "twenty-eight\n".to_string(),
                i => format!("{i}\n"),
            })
            .collect();
        let TextDiff::Hunks(h) = diff(&old, &new, 3, 100) else { panic!() };
        assert_eq!(h.len(), 2, "{h:?}");
        assert_eq!((h[1].old_start, h[1].old_lines), (25, 6), "25 到文件末尾的 30");
        // 空文件变成有内容：旧的一边起始行号为 0。
        let TextDiff::Hunks(h) = diff("", "x\n", 3, 100) else { panic!() };
        assert_eq!((h[0].old_start, h[0].old_lines, h[0].new_start, h[0].new_lines), (0, 0, 1, 1));
        // 只差最后的换行。
        assert!(matches!(diff("a", "a\n", 3, 100), TextDiff::Hunks(_)));
    }

    // covers: R211
    #[test]
    fn too_many_changes_and_binary() {
        let old: String = (0..200).map(|i| format!("{i}\n")).collect();
        let new: String = (0..200).map(|i| format!("x{i}\n")).collect();
        assert_eq!(diff(&old, &new, 3, 50), TextDiff::TooManyChanges);
        assert!(is_text(b"hello\n"));
        assert!(!is_text(b"\0\x01"));
        assert!(!is_text(&[0xff, 0xfe]));
    }
}
