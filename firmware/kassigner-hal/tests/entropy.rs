// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

//! The entropy trait, and the sources it must reject: a test supplies a
//! source that is dead, stuck or a counter, and checks that the health tests
//! notice.

use kassigner_hal::entropy::{health, Entropy, Error};

/// A source that returns whatever it was given.
struct Canned {
    words: &'static [u32],
    healthy: bool,
}

impl Entropy for Canned {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
        if !self.healthy {
            out.fill(0);
            return Err(Error::Unhealthy);
        }
        for (i, b) in out.iter_mut().enumerate() {
            *b = self.words[(i / 4) % self.words.len()].to_le_bytes()[i % 4];
        }
        Ok(())
    }
}

/// A source with nothing behind it.
struct Absent;

impl Entropy for Absent {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
        out.fill(0);
        Err(Error::Unavailable)
    }
}

/// A dead register reads zero, and every test says so. The RNG read at the
/// ESP32's address on an S3 returns zero on every read, and thirty-two zero
/// words hash to a respectable-looking digest.
#[test]
fn a_dead_register_fails_every_test() {
    let dead = [0u32; 32];
    assert!(!health::no_repeats(&dead));
    assert!(!health::all_distinct(&dead));
    assert!(!health::no_stuck_bits(&dead));
    assert!(!health::balanced(&dead));
    assert!(!health::all(&dead));
}

/// A free-running counter is caught. Repetition, distinctness and bit
/// balance all answer the same question and none detects structure, and the
/// mistake that gives a dead register, an address on the wrong peripheral,
/// gives a counter if it lands on a timer.
#[test]
fn a_counter_is_caught_by_the_tests_added_for_it() {
    // A SYSTIMER-like counter with a 0x40 stride, from a base chosen so the
    // window's bit count is ordinary, about 50%. From a sparse base the
    // balance band alone would catch it, and the test would pass for the
    // wrong reason: the claim is that the three structure-blind tests pass
    // something with almost no entropy.
    let counter: Vec<u32> = (0..32u32)
        .map(|i| 0x6DB6_DB40u32.wrapping_add(i * 0x40))
        .collect();

    // The three structure-blind tests all pass it.
    assert!(health::no_repeats(&counter), "no two are equal");
    assert!(health::all_distinct(&counter), "all thirty-two differ");
    assert!(
        health::balanced(&counter),
        "and the bit count sits in the band"
    );

    // The two structure tests do not.
    assert!(
        !health::no_stuck_bits(&counter),
        "its high and low bits never move"
    );
    assert!(
        !health::not_monotonic(&counter),
        "and every step goes the same way"
    );

    assert!(!health::all(&counter));
}

/// A source with a stuck half is caught: upper sixteen bits frozen, lower
/// sixteen live; distinct, non-repeating, with a plausible bit count.
#[test]
fn a_half_stuck_source_is_caught() {
    let stuck: Vec<u32> = (0..32u32)
        .map(|i| 0xDEAD_0000 | (i.wrapping_mul(0x9E37) & 0xFFFF))
        .collect();

    assert!(health::no_repeats(&stuck));
    assert!(health::all_distinct(&stuck));
    assert!(
        !health::no_stuck_bits(&stuck),
        "the upper half never changes"
    );
    assert!(!health::all(&stuck));
}

/// A window from a xorshift: no good RNG, but the tests ask whether a source
/// has died, not whether it is strong.
fn live() -> Vec<u32> {
    let mut x: u32 = 0x2545_F491;
    (0..32)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        })
        .collect()
}

/// A healthy-looking window passes: the control, since tests that only ever
/// reject are satisfied by a function that always returns false.
#[test]
fn a_live_looking_window_passes() {
    let live = live();

    assert!(health::no_repeats(&live));
    assert!(health::all_distinct(&live));
    assert!(health::no_stuck_bits(&live));
    assert!(health::not_monotonic(&live));
    assert!(health::balanced(&live));
    assert!(health::all(&live));
}

/// **A window under five words, too short to judge, passes the monotonic
/// check:** three or four words cannot give two steps each way. From five, a
/// counter is caught and a window that turns about passes.
#[test]
fn the_monotonic_check_judges_five_words_and_more() {
    for short in [&[1u32, 9, 4][..], &[1, 9, 4, 7], &[9, 1, 4, 2]] {
        assert!(health::not_monotonic(short), "{short:?}");
    }
    assert!(!health::not_monotonic(&[1, 2, 3, 4, 5]), "a counter");
    assert!(health::not_monotonic(&[1, 9, 4, 7, 2]), "up and down");
}

/// A biased source is caught by the band, but only a badly biased one: the
/// band is wide on purpose, as thirty-two words say nothing about quality. A
/// window with about 31% of its bits set passes and one under 2% does not.
#[test]
fn the_band_catches_gross_bias_only() {
    let mild: Vec<u32> = (0..32u32)
        .map(|i| 0x1111_1111 ^ i.wrapping_mul(7))
        .collect();
    assert!(health::balanced(&mild), "mild bias is not this test's job");

    let gross: Vec<u32> = (0..32u32).map(|i| i & 1).collect();
    assert!(!health::balanced(&gross), "almost all zeros is");
}

/// An absent source errors and leaves nothing behind: a caller that ignores
/// the result must not find something that looks like randomness.
#[test]
fn an_absent_source_leaves_the_buffer_zeroed() {
    let mut out = [0xFFu8; 32];
    assert_eq!(Absent.fill(&mut out).err(), Some(Error::Unavailable));
    assert_eq!(out, [0u8; 32]);

    assert_eq!(Absent.aux().err(), Some(Error::Unavailable));
}

/// An unhealthy source errors rather than returning what it drew.
#[test]
fn an_unhealthy_source_refuses() {
    let mut src = Canned {
        words: &[0, 0, 0, 0],
        healthy: false,
    };
    let mut out = [0xFFu8; 32];
    assert_eq!(src.fill(&mut out).err(), Some(Error::Unhealthy));
    assert_eq!(out, [0u8; 32], "nothing is left behind");
}

/// `aux` fills exactly what BIP340 signing needs.
#[test]
fn aux_is_thirty_two_bytes() {
    let mut src = Canned {
        words: &[0x1234_5678, 0x9ABC_DEF0],
        healthy: true,
    };
    let a = src.aux().expect("healthy");
    assert_eq!(a.len(), 32);
    assert_ne!(a, [0u8; 32]);
}

/// A degenerate window is not called healthy.
#[test]
fn an_empty_window_is_not_healthy() {
    assert!(!health::no_stuck_bits(&[]));
    assert!(!health::balanced(&[]));
    assert!(!health::all(&[]));
}

// ── Each test on its own ────────────────────────────────────────────────────

/// What each test says of a window, in the order [`health::all`] asks them:
/// no repeats, all distinct, no stuck bits, not monotonic, balanced.
fn verdicts(words: &[u32]) -> [bool; 5] {
    [
        health::no_repeats(words),
        health::all_distinct(words),
        health::no_stuck_bits(words),
        health::not_monotonic(words),
        health::balanced(words),
    ]
}

/// **A window only one test catches is refused**, so none of them can be
/// left out of [`health::all`]. No window fails `no_repeats` alone: what it
/// catches is not distinct either.
#[test]
fn a_window_that_fails_one_test_is_refused() {
    let alternating: Vec<u32> = (0..32)
        .map(|i| if i % 2 == 0 { 0x0F0F_0F0F } else { 0xF0F0_F0F0 })
        .collect();
    assert_eq!(verdicts(&alternating), [true, false, true, true, true]);
    assert!(!health::all(&alternating), "two values in turn");

    let stuck: Vec<u32> = live().iter().map(|w| w | 1).collect();
    assert_eq!(verdicts(&stuck), [true, true, false, true, true]);
    assert!(!health::all(&stuck), "one bit that never moves");

    let up = |i: u32| 0x1111_1111u32.wrapping_add(i * 0x0765_4321);
    let counter: Vec<u32> = (0..32).map(up).collect();
    assert_eq!(verdicts(&counter), [true, true, true, false, true]);
    assert!(!health::all(&counter), "a counter in steps so large");

    // One bit set in each, a different one each time, in no order.
    let sparse: Vec<u32> = (0..32).map(|i| 1 << (i * 13 % 32)).collect();
    assert_eq!(verdicts(&sparse), [true, true, true, true, false]);
    assert!(!health::all(&sparse), "almost all zeros");
}

/// **A counter that wraps inside the window is still one**, up or down: a
/// single step the other way does not save it, and two do.
#[test]
fn a_counter_that_wraps_is_refused() {
    let step = 0x0765_4321u32;
    let up: Vec<u32> = (0..32u32)
        .map(|i| 0x8000_0000u32.wrapping_add(i * step))
        .collect();
    let down: Vec<u32> = up.iter().rev().copied().collect();
    let ups = |w: &[u32]| w.windows(2).filter(|p| p[1] > p[0]).count();
    for (window, steps_up) in [(&up, 30), (&down, 1)] {
        assert_eq!(ups(window), steps_up);
        assert_eq!(verdicts(window), [true, true, true, false, true]);
        assert!(!health::all(window), "{steps_up} steps up of 31");
    }
    for (mut window, steps_up) in [(up, 29), (down, 2)] {
        // Two neighbours changed over, away from the wrap: one step more the
        // other way.
        window.swap(4, 5);
        assert_eq!(ups(&window), steps_up);
        assert!(health::all(&window), "{steps_up} steps up of 31");
    }
}

/// [`live`] with bits cleared or set, one at a time and spread over the
/// words and their bits, until `ones` are set of its 1,024.
fn with_ones(ones: u32) -> Vec<u32> {
    let mut words = live();
    let count = |w: &[u32]| w.iter().map(|w| w.count_ones()).sum::<u32>();
    let fewer = count(&words) > ones;
    for i in 0.. {
        if count(&words) == ones {
            break;
        }
        let bit = 1 << ((i * 11 + i / 32) % 32);
        if fewer {
            words[i % 32] &= !bit;
        } else {
            words[i % 32] |= bit;
        }
    }
    words
}

/// **The band's edges**: 307 and 716 bits set of 1,024 pass, 30% and 70%
/// rounded down, and one fewer or one more does not, with nothing else
/// wrong.
#[test]
fn a_window_just_past_the_band_is_refused() {
    for ones in [307, 716] {
        assert!(health::all(&with_ones(ones)), "{ones} bits");
    }
    for ones in [306, 717] {
        let window = with_ones(ones);
        assert_eq!(verdicts(&window), [true, true, true, true, false]);
        assert!(!health::all(&window), "{ones} bits");
    }
}
