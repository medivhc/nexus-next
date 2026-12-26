//! 同一台设备上多个 agent 各有自己的工作树（R199）：提交只把自己的改动搬到头上，提交记下是哪个 agent。
use nexus_drive_core::tree::{self, Entry, MemStore, Rebase, Store};
use nexus_drive_core::{Commit, CommitAgent, FileManifest, Hash};
use serde::Serialize;
use std::collections::BTreeMap;

fn file(store: &mut MemStore, text: &str) -> Entry {
    let bytes = text.as_bytes();
    store.put(bytes.to_vec());
    let manifest = store.put(FileManifest::from_chunks(&[bytes]).encode());
    Entry::File { manifest, size: bytes.len() as u64, exec: false }
}

fn snapshot(store: &mut MemStore, files: &[(&str, &str)]) -> Hash {
    let mut root = tree::empty(store);
    for (path, text) in files {
        let e = file(store, text);
        let parts: Vec<_> = path.split('/').map(str::to_string).collect();
        root = tree::set(store, root, &parts, e).unwrap();
    }
    root
}

/// 根下的全部文件：路径 → 内容。空目录记为 `<dir>`。
fn contents(store: &MemStore, root: Hash) -> BTreeMap<String, String> {
    tree::leaves(store, Some(root))
        .unwrap()
        .into_iter()
        .map(|(p, e)| {
            let text = match e {
                Entry::File { manifest, .. } => {
                    let m = FileManifest::decode(&store.get(&manifest).unwrap()).unwrap();
                    m.chunks.iter().map(|c| String::from_utf8(store.get(&c.hash).unwrap()).unwrap()).collect()
                }
                Entry::Dir { .. } => "<dir>".into(),
                Entry::Symlink { target } => format!("-> {target}"),
            };
            (p, text)
        })
        .collect()
}

fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
}

fn edit(store: &mut MemStore, root: Hash, path: &str, text: Option<&str>) -> Hash {
    let parts: Vec<_> = path.split('/').map(str::to_string).collect();
    match text {
        Some(t) => {
            let e = file(store, t);
            tree::set(store, root, &parts, e).unwrap()
        }
        None => tree::remove(store, root, &parts, true).unwrap(),
    }
}

// covers: R199 FP-R199-02
#[test]
fn each_agent_commits_only_its_own_changes() {
    let mut s = MemStore::default();
    let head = snapshot(&mut s, &[("shared.txt", "v1")]);
    // 两个 agent 从同一个根开始，各写各的；A 写了一半的文件 B 看不到，也不会被 B 交上去。
    let a = edit(&mut s, head, "a.txt", Some("A 的结果"));
    let b = edit(&mut s, head, "b-draft.txt", Some("B 写了一半"));
    let r = Rebase { fork: Some(head), ours: a, seen: Some(head), onto: Some(head), superseded: None };
    let (head2, conflicts) = tree::rebase(&mut s, r, "a").unwrap();
    assert!(conflicts.is_empty());
    assert_eq!(contents(&s, head2), map(&[("a.txt", "A 的结果"), ("shared.txt", "v1")]));

    // B 之后提交：头已经前进，B 的改动搬到新头上，A 的提交保留。
    let b = edit(&mut s, b, "b-draft.txt", Some("B 写完了"));
    let r = Rebase { fork: Some(head), ours: b, seen: Some(head), onto: Some(head2), superseded: None };
    let (head3, conflicts) = tree::rebase(&mut s, r, "b").unwrap();
    assert!(conflicts.is_empty());
    assert_eq!(contents(&s, head3), map(&[("a.txt", "A 的结果"), ("b-draft.txt", "B 写完了"), ("shared.txt", "v1")]));
}

// covers: R199 FP-R199-04
#[test]
fn same_file_changed_by_two_agents_is_a_conflict_not_a_silent_overwrite() {
    let mut s = MemStore::default();
    let head = snapshot(&mut s, &[("shared.txt", "v1"), ("keep.txt", "k")]);
    let a = edit(&mut s, head, "shared.txt", Some("A 改的"));
    let b = edit(&mut s, head, "shared.txt", Some("B 改的"));
    let b = edit(&mut s, b, "b.txt", Some("b"));
    let (head2, _) = tree::rebase(&mut s, Rebase { fork: Some(head), ours: a, seen: Some(head), onto: Some(head), superseded: None }, "a").unwrap();
    let (mine, conflicts) =
        tree::rebase(&mut s, Rebase { fork: Some(head), ours: b, seen: Some(head), onto: Some(head2), superseded: None }, "a").unwrap();
    assert_eq!(conflicts, vec!["shared.txt".to_string()]);
    // 本方的版本保留，对方（已提交的）版本另存，两边都不丢。
    assert_eq!(
        contents(&s, mine),
        map(&[("b.txt", "b"), ("keep.txt", "k"), ("shared.txt", "B 改的"), ("shared.txt.conflict-a", "A 改的")])
    );
    // 对方删掉、本方修改：本方的修改保留，没有另存（对方的版本就是没有）。
    let a = edit(&mut s, head, "keep.txt", None);
    let b = edit(&mut s, head, "keep.txt", Some("k2"));
    let (head2, _) = tree::rebase(&mut s, Rebase { fork: Some(head), ours: a, seen: Some(head), onto: Some(head), superseded: None }, "a").unwrap();
    let (mine, conflicts) =
        tree::rebase(&mut s, Rebase { fork: Some(head), ours: b, seen: Some(head), onto: Some(head2), superseded: None }, "a").unwrap();
    assert_eq!(conflicts, vec!["keep.txt".to_string()]);
    assert_eq!(contents(&s, mine), map(&[("keep.txt", "k2"), ("shared.txt", "v1")]));
    // 对方修改、本方删除：删除照办，对方的版本另存。
    let a = edit(&mut s, head, "keep.txt", Some("k3"));
    let b = edit(&mut s, head, "keep.txt", None);
    let (head2, _) = tree::rebase(&mut s, Rebase { fork: Some(head), ours: a, seen: Some(head), onto: Some(head), superseded: None }, "a").unwrap();
    let (mine, conflicts) =
        tree::rebase(&mut s, Rebase { fork: Some(head), ours: b, seen: Some(head), onto: Some(head2), superseded: None }, "a").unwrap();
    assert_eq!(conflicts, vec!["keep.txt".to_string()]);
    assert_eq!(contents(&s, mine), map(&[("keep.txt.conflict-a", "k3"), ("shared.txt", "v1")]));
}

// covers: R199 FP-R199-02
#[test]
fn uncommitted_work_the_agent_started_from_is_not_committed_by_it() {
    let mut s = MemStore::default();
    let head = snapshot(&mut s, &[("a.txt", "1")]);
    // 设备上的人有未提交的草稿；agent 从这份工作树开始，只改了 c.txt。
    let draft = edit(&mut s, head, "draft.txt", Some("人的草稿"));
    let draft = edit(&mut s, draft, "a.txt", Some("人改了一半"));
    let agent = edit(&mut s, draft, "c.txt", Some("agent"));
    let (new_head, conflicts) =
        tree::rebase(&mut s, Rebase { fork: Some(draft), ours: agent, seen: Some(head), onto: Some(head), superseded: None }, "x").unwrap();
    assert!(conflicts.is_empty());
    assert_eq!(contents(&s, new_head), map(&[("a.txt", "1"), ("c.txt", "agent")]), "人的草稿不进 agent 的提交");

    // 设备共用的工作树跟上新头：草稿还在，agent 的提交也在。
    let (shared, conflicts) =
        tree::rebase(&mut s, Rebase { fork: Some(head), ours: draft, seen: Some(head), onto: Some(new_head), superseded: Some(draft) }, "x")
            .unwrap();
    assert!(conflicts.is_empty());
    assert_eq!(contents(&s, shared), map(&[("a.txt", "人改了一半"), ("c.txt", "agent"), ("draft.txt", "人的草稿")]));
}

// covers: R199 FP-R199-05
#[test]
fn agent_edit_on_top_of_a_draft_replaces_the_draft_in_the_shared_tree() {
    let mut s = MemStore::default();
    let head = snapshot(&mut s, &[("a.txt", "1")]);
    let draft = edit(&mut s, head, "a.txt", Some("草稿"));
    let agent = edit(&mut s, draft, "a.txt", Some("草稿 + agent 补完"));
    let (new_head, conflicts) =
        tree::rebase(&mut s, Rebase { fork: Some(draft), ours: agent, seen: Some(head), onto: Some(head), superseded: None }, "x").unwrap();
    assert!(conflicts.is_empty());
    // 人的工作树里还是 agent 开始时看到的草稿：agent 的版本就是在它之上改的，直接采用，不算冲突。
    let (shared, conflicts) =
        tree::rebase(&mut s, Rebase { fork: Some(head), ours: draft, seen: Some(head), onto: Some(new_head), superseded: Some(draft) }, "x")
            .unwrap();
    assert!(conflicts.is_empty());
    assert_eq!(contents(&s, shared), map(&[("a.txt", "草稿 + agent 补完")]));
    // 人在 agent 开始之后又改了草稿：那就是冲突，人的版本保留，agent 提交的版本另存。
    let later = edit(&mut s, draft, "a.txt", Some("人又改了"));
    let (shared, conflicts) =
        tree::rebase(&mut s, Rebase { fork: Some(head), ours: later, seen: Some(head), onto: Some(new_head), superseded: Some(draft) }, "x")
            .unwrap();
    assert_eq!(conflicts, vec!["a.txt".to_string()]);
    assert_eq!(contents(&s, shared), map(&[("a.txt", "人又改了"), ("a.txt.conflict-x", "草稿 + agent 补完")]));
    // 人删掉的文件 agent 没动：新头上还有它，人的工作树里仍然没有。
    let deleted = edit(&mut s, head, "a.txt", None);
    let agent2 = edit(&mut s, head, "b.txt", Some("b"));
    let (h2, _) = tree::rebase(&mut s, Rebase { fork: Some(head), ours: agent2, seen: Some(head), onto: Some(head), superseded: None }, "x").unwrap();
    let (shared, conflicts) =
        tree::rebase(&mut s, Rebase { fork: Some(head), ours: deleted, seen: Some(head), onto: Some(h2), superseded: Some(head) }, "x").unwrap();
    assert!(conflicts.is_empty());
    assert_eq!(contents(&s, shared), map(&[("b.txt", "b")]));
}

// covers: R199 FP-R199-06
#[test]
fn empty_directories_and_file_dir_swaps_survive_a_rebase() {
    let mut s = MemStore::default();
    let head = snapshot(&mut s, &[("dir/x.txt", "x")]);
    let empty = tree::empty(&mut s);
    let ours = tree::set(&mut s, head, &["new-empty".into()], Entry::Dir { tree: empty }).unwrap();
    // 本方把目录 dir 换成同名文件。
    let ours = edit(&mut s, ours, "dir", None);
    let ours = edit(&mut s, ours, "dir", Some("现在是文件"));
    let (out, conflicts) =
        tree::rebase(&mut s, Rebase { fork: Some(head), ours, seen: Some(head), onto: Some(head), superseded: None }, "x").unwrap();
    assert!(conflicts.is_empty());
    assert_eq!(contents(&s, out), map(&[("dir", "现在是文件"), ("new-empty", "<dir>")]));

    // 对方在本方要换成文件的目录里新加了文件：本方的文件留下，对方的文件另存到冲突名下。
    let theirs = edit(&mut s, head, "dir/y.txt", Some("y"));
    let (out, conflicts) =
        tree::rebase(&mut s, Rebase { fork: Some(head), ours, seen: Some(head), onto: Some(theirs), superseded: None }, "x").unwrap();
    assert_eq!(conflicts, vec!["dir/y.txt".to_string()]);
    assert_eq!(contents(&s, out), map(&[("dir", "现在是文件"), ("dir.conflict-x/y.txt", "y"), ("new-empty", "<dir>")]));
}

#[derive(Serialize)]
struct LegacyCommit {
    tree: Hash,
    parents: Vec<Hash>,
    device: String,
    time_ms: u64,
    message: String,
}

// covers: R199 FP-R199-07
#[test]
fn commits_without_an_agent_keep_their_old_encoding_and_old_readers_still_decode_new_ones() {
    let plain = Commit { tree: Hash::of(b"t"), parents: vec![Hash::of(b"p")], device: "anchor".into(), time_ms: 7, message: "m".into(), agent: None };
    let mut legacy = vec![b'C'];
    legacy.extend(postcard::to_allocvec(&LegacyCommit { tree: plain.tree, parents: plain.parents.clone(), device: "anchor".into(), time_ms: 7, message: "m".into() }).unwrap());
    assert_eq!(plain.encode(), legacy, "没有 agent 的提交编码不变，哈希不变");
    assert_eq!(Commit::decode(&legacy), Some(plain.clone()));

    let by_agent = Commit { agent: Some(CommitAgent { label: "claude".into(), key: [9; 32] }), ..plain.clone() };
    let bytes = by_agent.encode();
    assert_eq!(Commit::decode(&bytes), Some(by_agent.clone()));
    assert_ne!(Hash::of(&bytes), Hash::of(&legacy), "记了 agent 的提交是另一个提交");
    // 旧版本按原有结构解码（postcard::from_bytes 忽略末尾）：读得懂，只是看不到 agent。
    let old: LegacyCommitDe = postcard::from_bytes(&bytes[1..]).unwrap();
    assert_eq!((old.device.as_str(), old.message.as_str(), old.tree), ("anchor", "m", plain.tree));
    // 末尾多出无法解释的字节时不当成合法提交。
    let mut junk = bytes.clone();
    junk.push(0);
    assert_eq!(Commit::decode(&junk), None);
}

#[derive(serde::Deserialize)]
struct LegacyCommitDe {
    tree: Hash,
    #[allow(dead_code)]
    parents: Vec<Hash>,
    device: String,
    #[allow(dead_code)]
    time_ms: u64,
    message: String,
}
