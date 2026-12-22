//! DOT parsing and reachability for `tofu graph` output, covering both the
//! saved-plan graph (`graph -plan=terraform.tfplan -type=plan`) and the
//! configuration/state-derived graph (`graph`, spec 20 5.8).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Dependency edges of the plan graph.
#[derive(Debug, Clone, Default)]
pub struct DotGraph {
    edges: BTreeMap<String, Vec<String>>,
}

impl DotGraph {
    /// Extract `"a" -> "b"` edges from DOT output. Node-only lines and
    /// edge attributes are ignored.
    #[must_use]
    pub fn parse(dot: &str) -> DotGraph {
        let mut graph = DotGraph::default();
        for line in dot.lines() {
            let Some((left, right)) = line.split_once("->") else {
                continue;
            };
            let from_nodes = quoted(left);
            let to_nodes = quoted(right);
            for from in from_nodes {
                for to in &to_nodes {
                    graph
                        .edges
                        .entry(from.clone())
                        .or_default()
                        .push(to.clone());
                }
            }
        }
        graph
    }

    /// Every node reachable from `from` over dependency edges, excluding
    /// `from` itself.
    #[must_use]
    pub fn reachable_from(&self, from: &str) -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::new();
        if let Some(next) = self.edges.get(from) {
            queue.extend(next.iter().cloned());
        }
        while let Some(node) = queue.pop_front() {
            if seen.insert(node.clone())
                && let Some(next) = self.edges.get(&node)
            {
                queue.extend(next.iter().cloned());
            }
        }
        seen
    }

    /// Sorted node addresses appearing in at least one edge.
    #[must_use]
    pub fn nodes(&self) -> Vec<String> {
        let mut all: BTreeSet<String> = self.edges.keys().cloned().collect();
        all.extend(self.edges.values().flatten().cloned());
        all.into_iter().collect()
    }
}

/// Double-quoted node IDs outside DOT attribute lists.
fn quoted(s: &str) -> Vec<String> {
    let mut nodes = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut attribute_depth = 0_usize;
    for ch in s.chars() {
        if in_quotes {
            if escaped {
                current.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                nodes.push(std::mem::take(&mut current));
                in_quotes = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        match ch {
            '[' => attribute_depth += 1,
            ']' => attribute_depth = attribute_depth.saturating_sub(1),
            '"' if attribute_depth == 0 => in_quotes = true,
            _ => {}
        }
    }
    nodes
}
