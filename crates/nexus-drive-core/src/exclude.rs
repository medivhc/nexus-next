//! 工作区导入时的排除规则（R203）：gitignore 风格的简化匹配。
//!
//! 纯计算：不读文件系统，不依赖系统时间；调用方负责读 `--exclude-from` 的文件内容。
//! 规则：
//! - 不含 `/` 的模式匹配任意层级的同名路径段（`node_modules` 匹配 `a/node_modules/x`）；
//! - 含 `/` 的模式按相对路径匹配（`/` 开头锚定根，语义相同，相对路径本来就从根算起）；
//! - `*` 匹配一段内任意字符（不跨 `/`），`?` 匹配一个非 `/` 字符，`**` 匹配任意（含 `/`），
//!   `**/` 可以匹配零层目录。

/// 一组排除模式。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exclude {
    patterns: Vec<String>,
}

impl Exclude {
    /// 从模式列表构造：去掉首尾空白；空行和以 `#` 开头的行忽略；末尾的 `/` 去掉。
    pub fn new<I: IntoIterator<Item = String>>(patterns: I) -> Self {
        let patterns = patterns.into_iter().filter_map(|p| normalize(&p)).collect();
        Self { patterns }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    /// 从 gitignore 风格的文本解析（每行一个模式，`#` 开头是注释）。
    pub fn parse_text(text: &str) -> Vec<String> {
        text.lines().filter_map(normalize).collect()
    }

    /// 相对路径（`/` 分隔，不含开头的 `/`）是否被排除。
    pub fn matches(&self, rel: &str) -> bool {
        let rel = rel.trim_start_matches("./").trim_start_matches('/');
        if rel.is_empty() {
            return false;
        }
        self.patterns.iter().any(|pat| {
            if let Some(anchored) = pat.strip_prefix('/') {
                path_or_ancestor(|p| glob_match(anchored, p), rel)
            } else if pat.contains('/') {
                path_or_ancestor(|p| glob_match(pat, p), rel)
            } else {
                rel.split('/').any(|seg| glob_match(pat, seg))
            }
        })
    }
}

/// 整路径或它的某一级祖先目录匹配（目录被排除时，里面的路径也随之排除）。
fn path_or_ancestor(f: impl Fn(&str) -> bool, rel: &str) -> bool {
    if f(rel) {
        return true;
    }
    let mut rest = rel;
    while let Some((head, _)) = rest.rsplit_once('/') {
        if f(head) {
            return true;
        }
        rest = head;
    }
    false
}

fn normalize(p: &str) -> Option<String> {
    let p = p.trim();
    if p.is_empty() || p.starts_with('#') {
        return None;
    }
    let p = p.trim_end_matches('/');
    if p.is_empty() {
        None
    } else {
        Some(p.to_string())
    }
}

/// 通配符匹配：`*` 不跨 `/`，`?` 一个非 `/` 字符，`**` 跨 `/`（`**/` 可匹配零层）。
pub fn glob_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut memo = vec![vec![None; t.len() + 1]; p.len() + 1];
    rec(&p, &t, 0, 0, &mut memo)
}

fn rec(p: &[char], t: &[char], pi: usize, ti: usize, memo: &mut Vec<Vec<Option<bool>>>) -> bool {
    if let Some(v) = memo[pi][ti] {
        return v;
    }
    let ans = if pi == p.len() {
        ti == t.len()
    } else if p[pi] == '*' {
        if pi + 1 < p.len() && p[pi + 1] == '*' {
            // `**`：吞任意字符（含 `/`）；`**/` 先试零层。
            let after = pi + 2;
            let mut ans = rec(p, t, after, ti, memo);
            if !ans && after < p.len() && p[after] == '/' {
                ans = rec(p, t, after + 1, ti, memo);
            }
            if !ans {
                for k in ti..t.len() {
                    if rec(p, t, after, k + 1, memo) {
                        ans = true;
                        break;
                    }
                }
            }
            ans
        } else {
            // `*`：零个或多个非 `/`。
            let mut k = ti;
            loop {
                if rec(p, t, pi + 1, k, memo) {
                    break true;
                }
                if k >= t.len() || t[k] == '/' {
                    break false;
                }
                k += 1;
            }
        }
    } else if p[pi] == '?' {
        ti < t.len() && t[ti] != '/' && rec(p, t, pi + 1, ti + 1, memo)
    } else {
        ti < t.len() && t[ti] == p[pi] && rec(p, t, pi + 1, ti + 1, memo)
    };
    memo[pi][ti] = Some(ans);
    ans
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclude_matches_globs_and_paths() {
        // covers: R203
        let ex = Exclude::new(vec![
            ".git".into(),
            "target/".into(),
            "node_modules".into(),
            "*.log".into(),
            "build/**".into(),
            "docs/**/*.tmp".into(),
        ]);
        assert!(ex.matches(".git"));
        assert!(ex.matches(".git/config"));
        assert!(ex.matches("crates/x/target/debug/a"));
        assert!(ex.matches("web/node_modules/left-pad/index.js"));
        assert!(ex.matches("a.log"));
        assert!(ex.matches("logs/server.log"));
        assert!(ex.matches("build/out/a.o"));
        assert!(ex.matches("build/a"));
        assert!(ex.matches("docs/a/b/x.tmp"));
        assert!(ex.matches("docs/x.tmp"));
        assert!(!ex.matches("src/main.rs"));
        assert!(!ex.matches("build2/a.o"));
        assert!(!ex.matches("logs/server.txt"));
        // 注释、空行、末尾 `/` 的解析
        let pats = Exclude::parse_text("# 忽略构建产物\n\n /dist \ntarget/\r\n");
        let ex2 = Exclude::new(pats);
        assert_eq!(ex2.patterns(), &["/dist", "target"]);
        assert!(ex2.matches("dist/a.js"));
        assert!(ex2.matches("target/x"));
        assert!(Exclude::default().is_empty());
        // `?` 与跨段
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "a/c"));
        assert!(glob_match("**/*.rs", "a/b/c.rs"));
        assert!(glob_match("**/*.rs", "c.rs"));
    }
}
