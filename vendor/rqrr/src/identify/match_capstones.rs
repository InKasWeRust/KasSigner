use alloc::vec::Vec;

use crate::CapStone;

#[derive(Debug, Clone)]
pub struct CapStoneGroup(pub CapStone, pub CapStone, pub CapStone);

#[derive(Clone, Copy, Debug, PartialEq)]
struct Neighbor {
    index: usize,
    distance: f32,
}

/// KASSIGNER: ceiling on each candidate-neighbour list.
/// `find_and_rank_possible_neighbors` ranks every pair from the two lists, so
/// where many capstones look like neighbours the pairs and their sort grow
/// with the product of the lengths; `MAX_CAPSTONES` bounds the capstones,
/// this the product. 32 is far above anything real: a capstone has one
/// horizontal and one vertical neighbour, and on an honest frame those
/// passing the 0.2 gradient test number in single digits.
const MAX_NEIGHBORS: usize = 32;

/// Add a candidate, keeping the `MAX_NEIGHBORS` closest, not the first
/// found: truncating in scan order would drop a real QR's neighbour whenever
/// enough noise came first. A true neighbour is a near one, so it is lost
/// only if `MAX_NEIGHBORS` candidates lie nearer still. A linear scan for
/// the farthest, not a heap: the list is 32 long and this runs once per
/// capstone pair.
fn push_bounded(list: &mut Vec<Neighbor>, cand: Neighbor) {
    if list.len() < MAX_NEIGHBORS {
        list.push(cand);
        return;
    }
    let mut worst = 0usize;
    for (i, n) in list.iter().enumerate() {
        if n.distance > list[worst].distance {
            worst = i;
        }
    }
    if cand.distance < list[worst].distance {
        list[worst] = cand;
    }
}

/// A horizontal and a vertical neighbour that may make a QR code with a
/// capstone, and how unequal their distances from it are: 0 for equal.
#[derive(Clone, Copy, Debug, PartialEq)]
struct NeighborSet {
    score: f32,
    h_index: usize,
    v_index: usize,
}

impl NeighborSet {
    /// Whether this pair is ranked before `other`: the lower score, and for
    /// equal scores the lower indices, so no two pairs tie.
    fn before(&self, other: &Self) -> bool {
        self.score
            .total_cmp(&other.score)
            .then(self.h_index.cmp(&other.h_index))
            .then(self.v_index.cmp(&other.v_index))
            .is_lt()
    }
}

/// Return each pair Capstone indexes that are likely to be from a QR code
/// Ordered from most symmetric to least symmetric
pub fn find_and_rank_possible_neighbors(capstones: &[CapStone], idx: usize) -> Vec<(usize, usize)> {
    const VIABILITY_THRESHOLD: f32 = 0.25;

    let (hlist, vlist) = find_possible_neighbors(capstones, idx);
    let mut res = Vec::new();
    /* Test each possible grouping */
    for hn in hlist {
        for vn in vlist.iter() {
            let score = {
                if hn.distance < vn.distance {
                    (1.0f32 - hn.distance / vn.distance).abs()
                } else {
                    (1.0f32 - vn.distance / hn.distance).abs()
                }
            };
            if score < VIABILITY_THRESHOLD {
                res.push(NeighborSet {
                    score,
                    h_index: hn.index,
                    v_index: vn.index,
                });
            }
        }
    }

    sort_flat(&mut res, NeighborSet::before);
    res.iter().map(|n| (n.h_index, n.v_index)).collect()
}

/// KASSIGNER: sort `items` by `before`, in place: a heap sort, two loops
/// that call nothing deeper as the list grows. Upstream's `sort_unstable_by`
/// calls itself, up to 20 deep for the full `MAX_NEIGHBORS` squared pairs in
/// an unlucky order, and a picture made for it could use up the 24 KB of
/// stack that two of the boards give the decoder.
fn sort_flat<T>(items: &mut [T], mut before: impl FnMut(&T, &T) -> bool) {
    let n = items.len();
    // The first `n` steps build a heap, its last-ranked item on top; each
    // later one moves the top past the heap's end and mends what is left.
    for step in 0..2 * n {
        let (mut parent, end) = if step < n {
            (n - 1 - step, n)
        } else {
            let end = 2 * n - 1 - step;
            items.swap(0, end);
            (0, end)
        };
        loop {
            let mut child = 2 * parent + 1;
            if child + 1 < end && before(&items[child], &items[child + 1]) {
                child += 1;
            }
            if child >= end || !before(&items[parent], &items[child]) {
                break;
            }
            items.swap(parent, child);
            parent = child;
        }
    }
}

fn find_possible_neighbors(capstones: &[CapStone], idx: usize) -> (Vec<Neighbor>, Vec<Neighbor>) {
    let cap = &capstones[idx];
    let mut hlist = Vec::new();
    let mut vlist = Vec::new();

    /* Look for potential neighbours by examining the relative gradients
     * from this capstone to others.
     */
    #[allow(clippy::needless_range_loop)]
    for others_idx in 0..capstones.len() {
        if others_idx == idx {
            continue;
        }

        let cmp_cap = &capstones[others_idx];

        let (mut u, mut v) = cap.c.unmap(&cmp_cap.center);
        u = (u - 3.5f32).abs();
        v = (v - 3.5f32).abs();

        if u < 0.2f32 * v {
            push_bounded(
                &mut hlist,
                Neighbor {
                    index: others_idx,
                    distance: v,
                },
            );
        }

        if v < 0.2f32 * u {
            push_bounded(
                &mut vlist,
                Neighbor {
                    index: others_idx,
                    distance: u,
                },
            );
        }
    }

    (hlist, vlist)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(index: usize, distance: f32) -> Neighbor {
        Neighbor { index, distance }
    }

    #[test]
    fn bounded_list_never_exceeds_the_cap() {
        // As written in `MAX_NEIGHBORS`: the pairs ranked are its square.
        assert_eq!(MAX_NEIGHBORS, 32);
        // Without the bound a list grows with the capstones.
        let mut l = Vec::new();
        for i in 0..10_000 {
            push_bounded(&mut l, n(i, (i % 977) as f32));
        }
        assert_eq!(l.len(), MAX_NEIGHBORS);
    }

    #[test]
    fn bounded_list_keeps_the_closest_not_the_first() {
        // Candidates arrive worst first; the nearest must survive, not the
        // first seen, or the bound costs honest decodes.
        let mut l = Vec::new();
        for i in 0..200usize {
            push_bounded(&mut l, n(i, (200 - i) as f32));
        }
        assert_eq!(l.len(), MAX_NEIGHBORS);
        let mut d: Vec<f32> = l.iter().map(|x| x.distance).collect();
        d.sort_by(|a, b| a.partial_cmp(b).unwrap());
        // Distances ran 200 down to 1, so the kept set must be 1..=32.
        assert_eq!(d.first().copied(), Some(1.0));
        assert_eq!(d.last().copied(), Some(MAX_NEIGHBORS as f32));
    }

    #[test]
    fn a_far_candidate_cannot_evict_a_near_one() {
        let mut l = Vec::new();
        for i in 0..MAX_NEIGHBORS {
            push_bounded(&mut l, n(i, 1.0));
        }
        push_bounded(&mut l, n(9999, 500.0));
        assert_eq!(l.len(), MAX_NEIGHBORS);
        assert!(
            l.iter().all(|x| x.index != 9999),
            "a farther candidate displaced a nearer one"
        );
    }

    #[test]
    fn under_the_cap_nothing_is_dropped() {
        // An honest frame's few candidates are all kept, in order.
        let mut l = Vec::new();
        for i in 0..5usize {
            push_bounded(&mut l, n(i, i as f32));
        }
        assert_eq!(l.len(), 5);
        for (i, e) in l.iter().enumerate() {
            assert_eq!(e.index, i);
        }
    }

    /// Lists of `n` pairs whose scores come in the orders a sort may find
    /// hard: shuffled, already in order, reversed, all equal, few values, and
    /// rising then falling.
    fn lists(n: usize) -> [Vec<NeighborSet>; 6] {
        let mut st = 0x2545_F491u32;
        let mut next = || {
            st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            st >> 12
        };
        let list = |score: &mut dyn FnMut(usize) -> u32| {
            (0..n)
                .map(|i| NeighborSet {
                    score: score(i) as f32 / 4_194_304.0,
                    // Pairs come out of the two lists in this order.
                    h_index: i / 32,
                    v_index: i % 32,
                })
                .collect()
        };
        [
            list(&mut |_| next()),
            list(&mut |i| i as u32),
            list(&mut |i| (n - i) as u32),
            list(&mut |_| 7),
            list(&mut |i| (i * 5 % 7) as u32),
            list(&mut |i| i.min(n - i) as u32),
        ]
    }

    #[test]
    fn pairs_are_ranked_by_score_and_ties_by_index() {
        for n in [0, 1, 2, 3, 10, 21, 100, MAX_NEIGHBORS * MAX_NEIGHBORS] {
            for (kind, list) in lists(n).into_iter().enumerate() {
                let mut ranked = list.clone();
                sort_flat(&mut ranked, NeighborSet::before);
                // The same pairs, by an unrelated way: each one's place is
                // the number of pairs ranked before it.
                assert_eq!(ranked.len(), n);
                for (place, pair) in ranked.iter().enumerate() {
                    let earlier = list
                        .iter()
                        .filter(|o| {
                            (o.score, o.h_index, o.v_index)
                                < (pair.score, pair.h_index, pair.v_index)
                        })
                        .count();
                    assert_eq!(place, earlier, "{n} pairs, kind {kind}");
                }
            }
        }
    }

    /// The stack the sort uses does not grow with the pairs: read inside the
    /// comparison, as the span of the addresses its local takes.
    #[test]
    fn ranking_more_pairs_goes_no_deeper() {
        let span = |list: &[NeighborSet]| {
            let mut list = list.to_vec();
            let (mut low, mut high) = (usize::MAX, 0);
            sort_flat(&mut list, |a, b| {
                let here = 0u8;
                let at = core::hint::black_box(&here) as *const u8 as usize;
                low = low.min(at);
                high = high.max(at);
                a.before(b)
            });
            high - low
        };
        let few = lists(10);
        let many = lists(MAX_NEIGHBORS * MAX_NEIGHBORS);
        for (kind, (few, many)) in few.iter().zip(&many).enumerate() {
            assert!(
                span(many) <= span(few),
                "kind {kind}: {} bytes for 1,024 pairs, {} for 10",
                span(many),
                span(few)
            );
        }
    }
}
