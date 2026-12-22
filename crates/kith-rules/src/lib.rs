//! Rules for kith's tests, for the places where review kept finding one kind of defect: a
//! property over generated inputs ([`check`]), and a rule over a small state model that is
//! searched breadth first ([`explore`]). Both are seeded, so a red run is the same run again, and
//! both print the smallest input or the shortest trace that breaks the rule. A dev-dependency
//! only: nothing here is in the daemon.

use std::collections::{HashMap, VecDeque};
use std::fmt::Debug;
use std::hash::Hash;

/// SplitMix64: a small, seeded generator with no state beyond its seed.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number in `0..n` (`n` at least 1).
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n.max(1)
    }

    /// True one time in `n`.
    pub fn chance(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
}

/// What [`check`] ran: the cases the property applied to, and the ones it did not.
#[derive(Debug, Default, PartialEq)]
pub struct Ran {
    pub checked: usize,
    pub skipped: usize,
}

/// Generate `cases` inputs with `gen`, from `seed`, and hold `prop` to each. `prop` answers
/// `Ok(true)` when the input is one the rule applies to, `Ok(false)` when it does not (say, a
/// manifest the daemon refuses), and `Err` with what is wrong. On the first `Err` the input is
/// shrunk greedily with `shrink` (each candidate is kept while `prop` still fails on it), and
/// the test panics with the smallest input found. Fewer than `min_checked` applicable inputs is
/// a failure too: a rule that applies to nothing proves nothing.
pub fn check<T: Clone + Debug>(
    name: &str,
    seed: u64,
    cases: usize,
    min_checked: usize,
    make: impl Fn(&mut Rng) -> T,
    shrink: impl Fn(&T) -> Vec<T>,
    prop: impl Fn(&T) -> Result<bool, String>,
) -> Ran {
    let mut rng = Rng::new(seed);
    let mut ran = Ran::default();
    for _ in 0..cases {
        let input = make(&mut rng);
        match prop(&input) {
            Ok(true) => ran.checked += 1,
            Ok(false) => ran.skipped += 1,
            Err(first) => {
                let (small, why) = shrunk(input, first, &shrink, &prop);
                panic!("{name}: failed on the smallest input found\n  input: {small:?}\n  {why}");
            }
        }
    }
    assert!(
        ran.checked >= min_checked,
        "{name}: only {} of {cases} generated inputs were applicable (at least {min_checked} needed); the generator does not reach the rule",
        ran.checked
    );
    ran
}

fn shrunk<T: Clone>(
    mut input: T,
    mut why: String,
    shrink: &impl Fn(&T) -> Vec<T>,
    prop: &impl Fn(&T) -> Result<bool, String>,
) -> (T, String) {
    // Each step keeps a smaller input that still fails; the bound keeps a pathological shrink finite.
    for _ in 0..10_000 {
        let next = shrink(&input).into_iter().find_map(|candidate| match prop(&candidate) {
            Err(reason) => Some((candidate, reason)),
            Ok(_) => None,
        });
        match next {
            Some((candidate, reason)) => {
                input = candidate;
                why = reason;
            }
            None => break,
        }
    }
    (input, why)
}

/// Explore every state reachable from `init` by `next` (each returns the actions it allows and
/// the state each leads to), breadth first, and hold `inv` to each. A violation panics with the
/// shortest trace to it: the actions, in order, from `init`. Returns the number of states seen.
/// States are compared by value, so `next` must be a function of the state alone.
pub fn explore<S, A>(
    name: &str,
    init: S,
    next: impl Fn(&S) -> Vec<(A, S)>,
    inv: impl Fn(&S) -> Result<(), String>,
    max_states: usize,
) -> usize
where
    S: Clone + Eq + Hash + Debug,
    A: Clone + Debug,
{
    // Each state's parent and the action that reached it: a trace is rebuilt from these.
    let mut parent: HashMap<S, Option<(S, A)>> = HashMap::new();
    let mut queue = VecDeque::new();
    parent.insert(init.clone(), None);
    queue.push_back(init);
    while let Some(state) = queue.pop_front() {
        if let Err(why) = inv(&state) {
            let mut trace = Vec::new();
            let mut at = state.clone();
            while let Some(Some((before, action))) = parent.get(&at) {
                trace.push(action.clone());
                at = before.clone();
            }
            trace.reverse();
            panic!(
                "{name}: invariant broken after {} steps\n  trace: {trace:?}\n  state: {state:?}\n  {why}",
                trace.len()
            );
        }
        for (action, after) in next(&state) {
            if !parent.contains_key(&after) {
                assert!(
                    parent.len() < max_states,
                    "{name}: more than {max_states} states; the model is too big"
                );
                parent.insert(after.clone(), Some((state.clone(), action)));
                queue.push_back(after);
            }
        }
    }
    parent.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_shrinks_to_the_smallest_failing_input() {
        let caught = std::panic::catch_unwind(|| {
            check(
                "numbers stay small",
                7,
                200,
                1,
                |rng| rng.below(1000),
                |n| if *n > 0 { vec![n / 2, n - 1] } else { vec![] },
                |n| {
                    if *n >= 10 {
                        Err(format!("{n} is 10 or more"))
                    } else {
                        Ok(true)
                    }
                },
            )
        });
        let text = format!("{:?}", caught.unwrap_err().downcast_ref::<String>());
        assert!(text.contains("input: 10"), "{text}");
    }

    #[test]
    fn explore_reports_the_shortest_trace() {
        let caught = std::panic::catch_unwind(|| {
            explore(
                "counter",
                0u32,
                |n| vec![("inc", n + 1), ("double", n * 2)],
                |n| if *n == 6 { Err("six".into()) } else { Ok(()) },
                100,
            )
        });
        let text = format!("{:?}", caught.unwrap_err().downcast_ref::<String>());
        // 0 -inc-> 1 -inc-> 2 -inc-> 3 -double-> 6 is the shortest way to 6: four steps.
        assert!(text.contains("invariant broken after 4 steps"), "{text}");
    }

    #[test]
    fn a_rule_that_applies_to_nothing_fails() {
        let caught =
            std::panic::catch_unwind(|| check("empty", 1, 10, 1, |rng| rng.below(2), |_| vec![], |_| Ok(false)));
        assert!(caught.is_err());
    }
}
