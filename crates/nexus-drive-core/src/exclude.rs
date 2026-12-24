//! Bounded, exclusion-only import patterns, not the full gitignore language.
#[derive(Default)]
pub struct Exclude {
    patterns: Vec<(String, bool, bool)>,
}
impl Exclude {
    pub fn new(patterns: Vec<String>) -> Result<Self, String> {
        let mut out = Vec::new();
        for raw in patterns {
            let p = raw.trim();
            if p.is_empty() || p.starts_with('#') { continue; }
            if p.starts_with('!') || p.contains(['[', ']', '\0']) {
                return Err(format!("不支持此排除规则：{p}（仅支持 *、?、**，不支持反选/字符类）"));
            }
            if out.len() >= 128 || p.len() > 512 {
                return Err("排除规则最多 128 条，每条最多 512 字节".into());
            }
            let anchored = p.starts_with('/');
            let directory_only = p.ends_with('/');
            let body = p.trim_start_matches('/').trim_end_matches('/');
            if body.is_empty() || body.split('/').any(|s| s.is_empty() || s == "." || s == "..") {
                return Err(format!("无效排除规则：{p}"));
            }
            out.push((body.into(), anchored || body.contains('/'), directory_only));
        }
        Ok(Self { patterns: out })
    }
    pub fn is_empty(&self) -> bool { self.patterns.is_empty() }
    /// Called for each entry before descent; matched directories are pruned.
    pub fn matches(&self, rel: &str, is_dir: bool) -> bool {
        self.patterns.iter().any(|(pat, anchored, dir_only)| {
            (!*dir_only || is_dir) && glob_match(pat, if *anchored { rel } else { rel.rsplit('/').next().unwrap_or(rel) })
        })
    }
}

/// Iterative O(pattern length * text length), O(text length) memory, no recursion.
/// **/ consumes zero or more whole path segments; ** otherwise spans separators.
fn glob_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut row = vec![false; t.len()+1];
    row[0] = true;
    let mut i=0;
    while i<p.len() {
        let mut next = vec![false; row.len()];
        let c=p[i];
        if c=='*' {
            let deep=p.get(i+1)==Some(&'*');
            if deep && p.get(i+2)==Some(&'/') {
                let mut reachable=false;
                next[0]=row[0];
                for j in 1..=t.len() {
                    reachable |= row[j-1];
                    next[j]=row[j] || (reachable && t[j-1]=='/');
                }
                i+=3;
            } else {
                next[0]=row[0];
                for j in 1..=t.len() {
                    next[j]=row[j] || (next[j-1] && (deep || t[j-1]!='/'));
                }
                i+=if deep {2} else {1};
            }
        } else {
            for j in 1..=t.len() {
                next[j]=row[j-1] && (c==t[j-1] || (c=='?' && t[j-1]!='/'));
            }
            i+=1;
        }
        row=next;
    }
    row[t.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn patterns_are_bounded_and_path_aware() {
        // covers: R283
        let x=Exclude::new(vec!["target/".into(),"*.log".into(),"/dist".into(),"docs/**/*.tmp".into(),r"a\b".into()]).unwrap();
        assert!(x.matches("x/target",true));
        assert!(!x.matches("target",false));
        assert!(x.matches("x/a.log",false));
        assert!(x.matches("dist",true));
        assert!(!x.matches("x/dist",true));
        assert!(x.matches("docs/a.tmp",false));
        assert!(x.matches("docs/sub/a.tmp",false));
        assert!(!x.matches("docs/x.tmp2",false));
        assert!(x.matches(r"a\b",false));
        assert!(!x.matches("a/b",false));
        assert!(Exclude::new(vec!["!".into()]).is_err());
        assert!(Exclude::new(vec!["a".repeat(513)]).is_err());
        assert!(Exclude::new(vec!["a".into();129]).is_err());
    }
}
