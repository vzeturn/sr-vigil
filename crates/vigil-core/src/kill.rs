//! Kill policy (`docs/04 §3`): the never-kill guard SG-001 and tree ordering. Pure and OS-free.

use std::collections::{HashMap, HashSet};

use crate::analysis::path::basename;

/// Hard rules that lift SG-001: the process is provably impersonating a system binary.
const LIFTING_RULES: [&str; 3] = ["HR-001", "HR-002", "HR-003"];

/// Why a kill was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Member of the never-kill set (or a pseudo-process) with no lifting hard rule.
    NeverKill,
    /// The process is Vigil itself or one of its components.
    SelfProcess,
}

/// Names that must never be killed: `never_kill = true` entries plus pseudo-processes.
#[derive(Debug, Clone, Default)]
pub struct NeverKill {
    names: HashSet<String>,
}

impl NeverKill {
    #[must_use]
    pub fn new(names: impl IntoIterator<Item = String>) -> Self {
        Self {
            names: names.into_iter().map(|n| n.to_ascii_lowercase()).collect(),
        }
    }

    /// SG-001. `image` is a path or a bare name; `hard_rule` is the identity's fired hard rule.
    ///
    /// # Errors
    /// [`Refusal::NeverKill`] when the name is protected and no lifting hard rule fired.
    pub fn check(&self, image: &str, hard_rule: Option<&str>) -> Result<(), Refusal> {
        let name = basename(image).to_ascii_lowercase();
        let lifted = hard_rule.is_some_and(|r| LIFTING_RULES.contains(&r));
        if self.names.contains(&name) && !lifted {
            Err(Refusal::NeverKill)
        } else {
            Ok(())
        }
    }
}

/// A process as the tree walker sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub pid: u32,
    pub ppid: u32,
    /// Sortable creation time; a child must be newer than its parent to count as a descendant.
    pub started: u64,
}

/// `root` plus all live descendants, leaves first (so a parent cannot respawn a killed child).
/// PID reuse is handled by requiring `child.started >= parent.started`.
#[must_use]
pub fn tree_order(root: u32, procs: &[Node]) -> Vec<u32> {
    let by_pid: HashMap<u32, &Node> = procs.iter().map(|n| (n.pid, n)).collect();
    let Some(start) = by_pid.get(&root) else {
        return Vec::new();
    };
    let mut children: HashMap<u32, Vec<&Node>> = HashMap::new();
    for n in procs {
        if n.pid != n.ppid {
            children.entry(n.ppid).or_default().push(n);
        }
    }
    let mut out = Vec::new();
    let mut seen = HashSet::from([root]);
    walk(start, &children, &mut seen, &mut out);
    out
}

fn walk(
    node: &Node,
    children: &HashMap<u32, Vec<&Node>>,
    seen: &mut HashSet<u32>,
    out: &mut Vec<u32>,
) {
    for c in children.get(&node.pid).into_iter().flatten() {
        if c.started >= node.started && seen.insert(c.pid) {
            walk(c, children, seen, out);
        }
    }
    out.push(node.pid);
}
