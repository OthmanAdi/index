// @agent-context: the PRECISION core — pure, deterministic, std-only set-cover.
//   tokenize() lowercases, splits on non-alphanumeric, drops a built-in English stopword
//   set and tokens shorter than 3 chars. minimal_cover() runs a deterministic GREEDY
//   set-cover: repeatedly pick the candidate covering the most still-uncovered task
//   tokens (tie-break: fewest total tokens, then name ascending), stopping when all task
//   tokens are covered OR no remaining candidate adds any coverage. It returns indices
//   into the ORIGINAL candidates slice. The algorithm only counts set intersections, so
//   it is independent of HashSet iteration order — fully deterministic. No I/O, no panics.

use std::collections::HashSet;

/// Built-in English stopword set. Common function words that carry no task signal.
/// Kept small and fixed so tokenization stays deterministic and dependency-free.
const STOPWORDS: &[&str] = &[
    "the", "and", "for", "are", "but", "not", "you", "all", "any", "can", "had", "her", "was",
    "one", "our", "out", "day", "get", "has", "him", "his", "how", "man", "new", "now", "old",
    "see", "two", "way", "who", "boy", "did", "its", "let", "put", "say", "she", "too", "use",
    "with", "this", "that", "from", "they", "have", "will", "your", "what", "when", "which",
    "their", "would", "there", "been", "into", "than", "then", "them", "these", "some", "more",
    "only", "over", "such", "most", "able", "also", "about", "after", "again", "could", "other",
    "should", "where", "while", "being",
];

/// Lowercase `text`, split on every non-alphanumeric boundary, then drop tokens that are
/// shorter than 3 chars OR in the built-in stopword set. Returns the unique token set.
pub fn tokenize(text: &str) -> HashSet<String> {
    let stop: HashSet<&str> = STOPWORDS.iter().copied().collect();
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase())
        .filter(|s| s.chars().count() >= 3)
        .filter(|s| !stop.contains(s.as_str()))
        .collect()
}

/// One coverage candidate: a skill id/name plus the token set it can cover.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub id: String,
    pub name: String,
    pub tokens: HashSet<String>,
}

/// Deterministic greedy EXACT set-cover.
///
/// Repeatedly selects the not-yet-selected candidate that covers the most still-uncovered
/// task tokens. Ties are broken deterministically: first fewest total tokens, then name
/// ascending. Stops when every task token is covered, or when no remaining candidate adds
/// any new coverage (marginal gain of 0) — the latter guard prevents both infinite loops
/// and the selection of a non-covering candidate. Returns the selected indices into the
/// ORIGINAL `candidates` slice, in selection order.
pub fn minimal_cover(task_tokens: &HashSet<String>, candidates: &[Candidate]) -> Vec<usize> {
    let mut uncovered: HashSet<String> = task_tokens.clone();
    let mut selected: Vec<usize> = Vec::new();
    let mut used: Vec<bool> = vec![false; candidates.len()];

    while !uncovered.is_empty() {
        let mut best: Option<(usize, usize, usize, &str)> = None;
        // tuple: (index, new_coverage, total_tokens, name)

        for (i, cand) in candidates.iter().enumerate() {
            if used[i] {
                continue;
            }
            let gain = cand
                .tokens
                .iter()
                .filter(|t| uncovered.contains(*t))
                .count();
            if gain == 0 {
                continue;
            }
            let total = cand.tokens.len();
            let name = cand.name.as_str();
            let replace = match best {
                None => true,
                Some((_, best_gain, best_total, best_name)) => {
                    // Maximize new coverage; tie-break: minimize total tokens, then name asc.
                    gain > best_gain
                        || (gain == best_gain && total < best_total)
                        || (gain == best_gain && total == best_total && name < best_name)
                }
            };
            if replace {
                best = Some((i, gain, total, name));
            }
        }

        match best {
            // No remaining candidate adds coverage -> stop (task may be partially covered).
            None => break,
            Some((idx, _, _, _)) => {
                used[idx] = true;
                selected.push(idx);
                for t in &candidates[idx].tokens {
                    uncovered.remove(t);
                }
            }
        }
    }

    selected
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> HashSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn tokenize_drops_stopwords_and_short_tokens() {
        // "the" is a >=3-char stopword (proves the stopword rule on its own).
        // "go" is a <3-char NON-stopword (proves the length rule on its own).
        let tokens = tokenize("Build the GraphQL gateway, go fast");
        assert!(tokens.contains("build"));
        assert!(tokens.contains("graphql"));
        assert!(tokens.contains("gateway"));
        assert!(tokens.contains("fast"));
        // stopword dropped despite being >=3 chars:
        assert!(!tokens.contains("the"));
        // short token dropped despite NOT being a stopword:
        assert!(!tokens.contains("go"));
        // lowercasing happened:
        assert!(!tokens.contains("GraphQL"));
    }

    #[test]
    fn minimal_cover_picks_minimal_covering_set() {
        // task {alpha, beta, gamma}; A={alpha,beta}, B={gamma}, C={alpha}.
        // Greedy picks A first (covers 2), then B (covers gamma). C is never selected.
        let task = set(&["alpha", "beta", "gamma"]);
        let candidates = vec![
            Candidate {
                id: "A".into(),
                name: "A".into(),
                tokens: set(&["alpha", "beta"]),
            },
            Candidate {
                id: "B".into(),
                name: "B".into(),
                tokens: set(&["gamma"]),
            },
            Candidate {
                id: "C".into(),
                name: "C".into(),
                tokens: set(&["alpha"]),
            },
        ];
        let selected = minimal_cover(&task, &candidates);
        assert_eq!(selected, vec![0, 1]);
        assert!(!selected.contains(&2));
    }

    #[test]
    fn minimal_cover_tie_break_is_deterministic() {
        // Two candidates with EQUAL new coverage for the task. Tie-break order:
        //   1) fewest total tokens, 2) name ascending.
        // task {x, y}. "big" covers x with 3 total tokens; "small" covers x with 1.
        // Both have gain 1 on x first; fewest-total wins -> "small" (index 1) is picked.
        let task = set(&["x", "y"]);
        let candidates = vec![
            Candidate {
                id: "big".into(),
                name: "big".into(),
                tokens: set(&["x", "noise1", "noise2"]),
            },
            Candidate {
                id: "small".into(),
                name: "small".into(),
                tokens: set(&["x"]),
            },
            Candidate {
                id: "ycov".into(),
                name: "ycov".into(),
                tokens: set(&["y"]),
            },
        ];
        let selected = minimal_cover(&task, &candidates);
        // "small" (1) chosen over "big" (0) on the fewest-total tie-break, then ycov (2).
        assert_eq!(selected, vec![1, 2]);
    }

    #[test]
    fn minimal_cover_stops_when_no_candidate_adds_coverage() {
        // task has a token no candidate covers -> greedy must terminate, not loop.
        let task = set(&["alpha", "orphan"]);
        let candidates = vec![Candidate {
            id: "A".into(),
            name: "A".into(),
            tokens: set(&["alpha"]),
        }];
        let selected = minimal_cover(&task, &candidates);
        assert_eq!(selected, vec![0]);
    }
}
