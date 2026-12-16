//! 按行比较两段文本，输出统一格式（unified diff）。给 MCP 的 `nexus_drive_diff` 用（R198）。
//!
//! 只在命令行里计算：两边的内容用已有的读文件请求取来，不改线上协议。

/// 每一行的去向。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Equal,
    Delete,
    Insert,
}

/// 编辑脚本里的一步：`a`、`b` 是两边的行号（从 0 开始）；删除时 `b` 无意义，插入时 `a` 无意义。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Edit {
    op: Op,
    a: usize,
    b: usize,
}

/// 改动太多时不再找最短编辑：整段删掉再整段加上。结果仍然正确，只是不够精细。
const MAX_D: usize = 4000;

/// 比较结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextDiff {
    /// 统一格式的文本；两边相同时为空。
    pub text: String,
    pub added: usize,
    pub removed: usize,
    /// `text` 超过上限被截断了。
    pub truncated: bool,
}

/// 按行切开，每行保留它的换行符。
fn lines(s: &str) -> Vec<&str> {
    s.split_inclusive('\n').collect()
}

/// Myers 最短编辑（O((N+M)·D)）。先去掉相同的开头和结尾，中间部分改动超过 [`MAX_D`] 时退化为整段替换。
fn edits(a: &[&str], b: &[&str]) -> Vec<Edit> {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..].iter().rev().zip(b[prefix..].iter().rev()).take_while(|(x, y)| x == y).count();
    let (am, bm) = (&a[prefix..a.len() - suffix], &b[prefix..b.len() - suffix]);
    let mut out: Vec<Edit> = (0..prefix).map(|i| Edit { op: Op::Equal, a: i, b: i }).collect();
    for e in middle(am, bm) {
        out.push(Edit { op: e.op, a: e.a + prefix, b: e.b + prefix });
    }
    let (sa, sb) = (a.len() - suffix, b.len() - suffix);
    out.extend((0..suffix).map(|i| Edit { op: Op::Equal, a: sa + i, b: sb + i }));
    out
}

fn middle(a: &[&str], b: &[&str]) -> Vec<Edit> {
    let (n, m) = (a.len(), b.len());
    let replace_all = || {
        let mut v: Vec<Edit> = (0..n).map(|i| Edit { op: Op::Delete, a: i, b: 0 }).collect();
        v.extend((0..m).map(|j| Edit { op: Op::Insert, a: n, b: j }));
        v
    };
    if n == 0 || m == 0 {
        return replace_all();
    }
    let max = n + m;
    let off = max as isize;
    let mut v = vec![0usize; 2 * max + 2];
    let mut trace: Vec<Vec<usize>> = Vec::new();
    let mut found = None;
    'outer: for d in 0..=max.min(MAX_D) {
        trace.push(v.clone());
        let d = d as isize;
        let mut k = -d;
        while k <= d {
            let idx = (k + off) as usize;
            let mut x = if k == -d || (k != d && v[idx - 1] < v[idx + 1]) { v[idx + 1] } else { v[idx - 1] + 1 };
            let mut y = (x as isize - k) as usize;
            while x < n && y < m && a[x] == b[y] {
                x += 1;
                y += 1;
            }
            v[idx] = x;
            if x >= n && y >= m {
                found = Some(d as usize);
                break 'outer;
            }
            k += 2;
        }
    }
    let Some(dmax) = found else { return replace_all() };
    // 从终点倒着走回起点。
    let mut rev = Vec::new();
    let (mut x, mut y) = (n as isize, m as isize);
    for d in (0..=dmax).rev() {
        let v = &trace[d];
        let d = d as isize;
        let k = x - y;
        let at = |k: isize| v[(k + off) as usize] as isize;
        let prev_k = if k == -d || (k != d && at(k - 1) < at(k + 1)) { k + 1 } else { k - 1 };
        let (prev_x, prev_y) = if d == 0 { (0, 0) } else { (at(prev_k), at(prev_k) - prev_k) };
        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            rev.push(Edit { op: Op::Equal, a: x as usize, b: y as usize });
        }
        if d > 0 {
            if x == prev_x {
                rev.push(Edit { op: Op::Insert, a: x as usize, b: prev_y as usize });
            } else {
                rev.push(Edit { op: Op::Delete, a: prev_x as usize, b: y as usize });
            }
        }
        x = prev_x;
        y = prev_y;
    }
    rev.reverse();
    rev
}

/// 一行输出：去掉换行符再加回来，没有换行结尾的行后面注明。
fn push_line(out: &mut String, mark: char, line: &str) {
    out.push(mark);
    match line.strip_suffix('\n') {
        Some(body) => {
            out.push_str(body);
            out.push('\n');
        }
        None => {
            out.push_str(line);
            out.push_str("\n\\ No newline at end of file\n");
        }
    }
}

/// 统一格式的一个区段头里的范围：`起始,行数`，行数为 0 时起始是前一行。
fn range(start: usize, len: usize) -> String {
    match len {
        0 => format!("{start},0"),
        1 => format!("{}", start + 1),
        _ => format!("{},{len}", start + 1),
    }
}

/// 比较 `old` 和 `new`，带 `context` 行上下文；输出超过 `max_bytes` 时截断。
pub fn unified(old: &str, new: &str, old_label: &str, new_label: &str, context: usize, max_bytes: usize) -> TextDiff {
    let (a, b) = (lines(old), lines(new));
    let script = edits(&a, &b);
    let added = script.iter().filter(|e| e.op == Op::Insert).count();
    let removed = script.iter().filter(|e| e.op == Op::Delete).count();
    if added == 0 && removed == 0 {
        return TextDiff { text: String::new(), added, removed, truncated: false };
    }
    // 把改动按上下文分组：两处改动之间相同的行不超过 2·context 时并进同一个区段。
    let changed: Vec<usize> = script.iter().enumerate().filter(|(_, e)| e.op != Op::Equal).map(|(i, _)| i).collect();
    let mut groups: Vec<(usize, usize)> = Vec::new();
    for &i in &changed {
        let lo = i.saturating_sub(context);
        let hi = (i + context + 1).min(script.len());
        match groups.last_mut() {
            Some(g) if lo <= g.1 => g.1 = hi,
            _ => groups.push((lo, hi)),
        }
    }
    let mut text = format!("--- {old_label}\n+++ {new_label}\n");
    let mut truncated = false;
    for (lo, hi) in groups {
        let part = &script[lo..hi];
        let a_len = part.iter().filter(|e| e.op != Op::Insert).count();
        let b_len = part.iter().filter(|e| e.op != Op::Delete).count();
        // 区段在两边的起点：第一步的行号（插入在 a 侧、删除在 b 侧也都给出了位置）。
        let a_start = part[0].a;
        let b_start = part[0].b;
        let mut hunk = format!("@@ -{} +{} @@\n", range(a_start, a_len), range(b_start, b_len));
        for e in part {
            match e.op {
                Op::Equal => push_line(&mut hunk, ' ', a[e.a]),
                Op::Delete => push_line(&mut hunk, '-', a[e.a]),
                Op::Insert => push_line(&mut hunk, '+', b[e.b]),
            }
        }
        if text.len() + hunk.len() > max_bytes {
            truncated = true;
            break;
        }
        text.push_str(&hunk);
    }
    TextDiff { text, added, removed, truncated }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(old: &str, new: &str) -> String {
        // 用编辑脚本从 old 重建 new，验证脚本正确。
        let (a, b) = (lines(old), lines(new));
        let mut out = String::new();
        for e in edits(&a, &b) {
            match e.op {
                Op::Equal => {
                    assert_eq!(a[e.a], b[e.b]);
                    out.push_str(a[e.a]);
                }
                Op::Insert => out.push_str(b[e.b]),
                Op::Delete => {}
            }
        }
        out
    }

    #[test]
    fn edit_script_rebuilds_the_new_text() {
        let cases = [
            ("", ""),
            ("", "a\n"),
            ("a\n", ""),
            ("a\nb\nc\n", "a\nc\n"),
            ("a\nb\nc\n", "a\nb\nx\nc\n"),
            ("a\nb\nc\nd\n", "d\nc\nb\na\n"),
            ("x\ny", "x\nz"),
            ("1\n2\n3\n4\n5\n6\n7\n8\n9\n", "1\n2\nthree\n4\n5\n6\n7\neight\n9\nten\n"),
        ];
        for (old, new) in cases {
            assert_eq!(apply(old, new), new, "{old:?} -> {new:?}");
        }
    }

    #[test]
    fn identical_texts_have_no_diff() {
        let d = unified("a\nb\n", "a\nb\n", "a", "b", 3, 1 << 20);
        assert_eq!(d, TextDiff { text: String::new(), added: 0, removed: 0, truncated: false });
    }

    #[test]
    fn unified_output_matches_the_usual_format() {
        let old = "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n";
        let new = "1\n2\nthree\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n";
        let d = unified(old, new, "a/f", "b/f", 3, 1 << 20);
        assert_eq!((d.added, d.removed, d.truncated), (2, 1, false));
        assert_eq!(
            d.text,
            "--- a/f\n+++ b/f\n@@ -1,6 +1,6 @@\n 1\n 2\n-3\n+three\n 4\n 5\n 6\n@@ -10,3 +10,4 @@\n 10\n 11\n 12\n+13\n"
        );
    }

    #[test]
    fn missing_final_newline_is_marked() {
        let d = unified("a", "b", "x", "y", 3, 1 << 20);
        assert_eq!(d.text, "--- x\n+++ y\n@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+b\n\\ No newline at end of file\n");
    }

    #[test]
    fn added_and_removed_files_use_empty_ranges() {
        let d = unified("", "a\nb\n", "x", "y", 3, 1 << 20);
        assert_eq!(d.text, "--- x\n+++ y\n@@ -0,0 +1,2 @@\n+a\n+b\n");
        let d = unified("a\n", "", "x", "y", 3, 1 << 20);
        assert_eq!(d.text, "--- x\n+++ y\n@@ -1 +0,0 @@\n-a\n");
    }

    #[test]
    fn long_output_is_truncated_at_hunk_boundaries() {
        let old: String = (0..200).map(|i| format!("line {i}\n")).collect();
        let new: String = (0..200).map(|i| if i % 10 == 0 { format!("changed {i}\n") } else { format!("line {i}\n") }).collect();
        let d = unified(&old, &new, "x", "y", 1, 300);
        assert!(d.truncated);
        assert!(d.text.len() <= 300, "{}", d.text.len());
        assert!(d.text.ends_with('\n'));
        assert_eq!((d.added, d.removed), (20, 20), "计数按完整比较，不受截断影响");
    }

    #[test]
    fn too_many_changes_fall_back_to_replacing_everything() {
        let old: String = (0..(MAX_D + 10)).map(|i| format!("a{i}\n")).collect();
        let new: String = (0..(MAX_D + 10)).map(|i| format!("b{i}\n")).collect();
        assert_eq!(apply(&old, &new), new);
    }
}
