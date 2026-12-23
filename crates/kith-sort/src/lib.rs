//! Sorting short lists by one compiled sort.
//!
//! `slice::sort_by` compiles its whole algorithm anew for each type and each order it is given:
//! some 3 kB every time, for a list of a few names. Here the places in the list are sorted, by a
//! sort that is compiled once and asks for the order of two places, and then the items are moved
//! to theirs. The result is the one of the standard sort: stable, the same for the same order.
//!
//! It costs an index for each item and a call for each comparison. For lists of thousands, or on
//! a path that runs for every packet, use the slice's own.

use std::cmp::Ordering;

/// `slice::sort_by`.
pub fn by<T>(items: &mut [T], mut order: impl FnMut(&T, &T) -> Ordering) {
    for (to, from) in moves(items.len(), &mut |a, b| order(&items[a], &items[b])) {
        items.swap(to, from);
    }
}

/// `slice::sort_by_key`.
pub fn by_key<T, K: Ord>(items: &mut [T], mut key: impl FnMut(&T) -> K) {
    by(items, |a, b| key(a).cmp(&key(b)));
}

/// `slice::sort`.
pub fn all<T: Ord>(items: &mut [T]) {
    by(items, T::cmp);
}

/// The swaps that put `count` items in order: each brings one item to its place, for good.
fn moves(count: usize, order: &mut dyn FnMut(usize, usize) -> Ordering) -> Vec<(usize, usize)> {
    // For each place, where the item that goes there is now.
    let mut from: Vec<usize> = (0..count).collect();
    from.sort_by(|&a, &b| order(a, b));
    let mut swaps = Vec::new();
    for first in 0..count {
        // A ring of places, each filled from the next. (A place that is done is its own.)
        let mut to = first;
        while from[to] != first {
            let next = std::mem::replace(&mut from[to], to);
            swaps.push((to, next));
            to = next;
        }
        from[to] = to;
    }
    swaps
}

#[cfg(test)]
mod tests {
    /// Lists of every length up to 40 and some longer, with few different keys so that many are
    /// equal: the order is the standard sort's, item for item.
    #[test]
    fn the_order_is_the_standard_sorts() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for count in (0..40).chain([100, 1000]) {
            for keys in [1, 2, 7, u64::MAX] {
                let list: Vec<(u64, usize)> = (0..count).map(|at| (next() % keys, at)).collect();
                let mut sorted = list.clone();
                sorted.sort_by_key(|item| item.0);
                let mut ours = list.clone();
                super::by_key(&mut ours, |item| item.0);
                assert_eq!(ours, sorted);
                let mut ours = list.clone();
                super::by(&mut ours, |a, b| b.0.cmp(&a.0));
                sorted = list.clone();
                sorted.sort_by_key(|item| std::cmp::Reverse(item.0));
                assert_eq!(ours, sorted);
                let mut texts: Vec<String> = list.iter().map(|item| item.0.to_string()).collect();
                let mut ours = texts.clone();
                super::all(&mut ours);
                texts.sort();
                assert_eq!(ours, texts);
            }
        }
    }

    #[test]
    fn a_sorted_list_moves_nothing() {
        assert!(super::moves(50, &mut |a, b| a.cmp(&b)).is_empty());
        assert!(super::moves(50, &mut |_, _| std::cmp::Ordering::Equal).is_empty());
    }
}
