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

//! A finger that was down when the unit wiped itself: the flow after the wipe
//! hears nothing of it, and everything of the next.

use kassigner_fw::touch::Action;

use super::*;
use crate::touch_fails::{Loop, Reads, Touches, FILTER};
use Reads::{Empty, Failed, Finger, Landing};

/// On Home's Scan card, which opens the scanner.
fn on_scan() -> (u16, u16) {
    point(scan())
}

/// On the same card, in the rows the Waveshare's filter judges.
fn in_the_rows() -> (u16, u16) {
    let at = (on_scan().0, FILTER.top + 10);
    assert!(brand::zone(SCALE, brand::Target::Card(0)).contains(at.0, at.1));
    at
}

fn on_logo() -> (u16, u16) {
    point(tap_in(brand::zone(SCALE, brand::Target::Logo)))
}

/// Between the cards, where a touch does nothing.
const NOWHERE: (u16, u16) = (160, 60);

/// Up to a wipe: the reads, and how long before the wipe the last begin.
type Before = fn(&mut Flow<'_, 1>, &mut Loop);

/// Untouched but for a finger that went down at `at` and stayed.
fn idle_under(f: &mut Flow<'_, 1>, l: &mut Loop, at: (u16, u16)) {
    let pressed = l.now_us + 5_000;
    l.run(f, 100, Finger(at));
    l.now_us = pressed + IDLE_WIPE_US - 100_000;
}

/// Untouched since a tap that did nothing, up to `before_us` short of the
/// wipe.
fn idle(f: &mut Flow<'_, 1>, l: &mut Loop, before_us: u64) {
    f.touch(Event::Tap {
        x: NOWHERE.0,
        y: NOWHERE.1,
    });
    l.now_us = f.now_us() + IDLE_WIPE_US - before_us;
}

/// A unit with a seed on Home, wiped after `before`, then read as `after`
/// says. The new flow hears nothing of it and is where it would be
/// untouched; the next tap opens the scanner.
fn hears_nothing(what: &str, touches: Touches, before: Before, after: &[(u64, Reads)]) {
    let mut m = Memory::new();
    let mut l = {
        let mut f: Flow<'_, 1> = seeded(&mut m);
        assert_eq!((f.state(), f.seed_count()), (State::Home, 1));
        let mut l = Loop::new(&f, touches);
        before(&mut f, &mut l);
        assert_eq!(f.seed_count(), 0, "{what}: wiped");
        l
    };
    let mut f: Flow<'_, 1> = flow(&mut m, &[]);
    l.take_over(&mut f);
    // WIPED's time runs from the first tick, a pass from now.
    let up = f.now_us() + 5_000;
    let shown = f.state();
    for &(ms, reads) in after {
        for _ in 0..ms / 5 {
            l.run(&mut f, 5, reads);
            let rests = if shown == State::Wiped && l.now_us < up + WIPED_US {
                State::Wiped
            } else {
                State::Home
            };
            assert_eq!(f.state(), rests, "{what}, after {reads:?}");
        }
    }
    assert_eq!(l.heard, [], "{what}");
    assert_eq!(l.commands, [], "{what}");

    // The next touch works as any.
    l.run(&mut f, WIPED_US / 1_000, Empty);
    l.tap(&mut f, on_scan());
    assert_eq!(f.state(), State::Scanning, "{what}: the next tap");
    assert_eq!(l.commands, [Command::CameraOn], "{what}");
}

/// **A finger down at the idle wipe opens nothing when it lifts**, on the card
/// it was on all along.
#[test]
fn a_finger_down_at_the_idle_wipe_opens_nothing() {
    for touches in Loop::units() {
        hears_nothing(
            "down on Scan",
            touches,
            |f, l| {
                idle_under(f, l, on_scan());
                l.until_wiped(f, Finger(on_scan()));
            },
            &[(500, Finger(on_scan())), (100, Empty)],
        );
    }
}

/// **Nor does one that moves first**, or that the panel loses.
#[test]
fn a_finger_that_moves_after_the_idle_wipe_opens_nothing() {
    for touches in Loop::units() {
        for after in [
            [(50, Finger(NOWHERE)), (50, Finger(on_scan())), (100, Empty)],
            [
                (50, Finger(on_logo())),
                (50, Finger(on_scan())),
                (100, Empty),
            ],
            [(100, Failed), (50, Finger(on_scan())), (100, Empty)],
        ] {
            hears_nothing(
                "moving",
                touches,
                |f, l| {
                    idle_under(f, l, NOWHERE);
                    l.until_wiped(f, Finger(NOWHERE));
                },
                &after,
            );
        }
    }
}

/// **Nor one that had just lifted**: a lift is known only once the panel has
/// read empty for a while, and the wipe can come first.
#[test]
fn a_finger_lifting_at_the_idle_wipe_opens_nothing() {
    for touches in Loop::units() {
        hears_nothing(
            "just lifted",
            touches,
            |f, l| {
                idle_under(f, l, on_scan());
                l.run(f, 85, Finger(on_scan()));
                l.until_wiped(f, Empty);
            },
            &[(100, Empty)],
        );
    }
}

/// **Nor one the filter is still judging**, whose press and tap are said
/// together once it lifts. Home is wiped to Home, so the screen does not
/// change under it.
#[test]
fn a_finger_the_filter_judges_at_the_idle_wipe_opens_nothing() {
    for after in [
        &[(200, Finger(in_the_rows())), (100, Empty)][..],
        &[
            (200, Finger(in_the_rows())),
            (50, Finger(on_scan())),
            (100, Empty),
        ],
    ] {
        hears_nothing(
            "being judged",
            Loop::filtered(),
            |f, l| {
                idle(f, l, 100_000);
                l.until_wiped(f, Finger(in_the_rows()));
            },
            after,
        );
    }
}

/// **Nor one not yet known for a finger**, seen once before the wipe and
/// confirmed after it. The M5's first report is a finger at once, and puts
/// the wipe off.
#[test]
fn a_finger_not_confirmed_at_the_idle_wipe_opens_nothing() {
    let [p4, _, waveshare] = Loop::units();
    for touches in [p4, waveshare] {
        hears_nothing(
            "not confirmed",
            touches,
            |f, l| {
                idle(f, l, 10_000);
                l.until_wiped(f, Landing(on_scan()));
            },
            &[
                (50, Landing(on_scan())),
                (50, Finger(on_scan())),
                (100, Empty),
            ],
        );
    }
}

/// **The finger that held the logo does nothing more**: lifted on WIPED or
/// once Home is back, still, moving to a card, or held on.
#[test]
fn the_finger_that_held_the_logo_opens_nothing() {
    let wiped_ms = WIPED_US / 1_000;
    let held_ms = wiped_ms + WIPE_HOLD_US / 1_000 + 500;
    for touches in Loop::units() {
        for after in [
            &[(100, Empty)][..],
            &[(wiped_ms + 100, Finger(on_logo())), (100, Empty)],
            &[(100, Finger(on_scan())), (100, Empty)],
            &[(wiped_ms + 100, Finger(on_scan())), (100, Empty)],
            &[(wiped_ms + 100, Finger(in_the_rows())), (100, Empty)],
            &[
                (held_ms, Finger(on_logo())),
                (50, Finger(on_scan())),
                (100, Empty),
            ],
        ] {
            hears_nothing(
                "the logo's",
                touches,
                |f, l| l.until_wiped(f, Finger(on_logo())),
                after,
            );
        }
    }
}

/// **With no finger down at the idle wipe the first tap after it counts**, at
/// once.
#[test]
fn the_first_tap_after_a_wipe_counts() {
    for touches in Loop::units() {
        let mut m = Memory::new();
        let mut l = {
            let mut f: Flow<'_, 1> = seeded(&mut m);
            let mut l = Loop::new(&f, touches);
            idle(&mut f, &mut l, 100_000);
            l.until_wiped(&mut f, Empty);
            l
        };
        let mut f: Flow<'_, 1> = flow(&mut m, &[]);
        l.take_over(&mut f);
        l.tap(&mut f, on_scan());
        let (x, y) = on_scan();
        assert_eq!(l.heard, [Action::Down { x, y }, Action::Up { x, y }]);
        assert_eq!(f.state(), State::Scanning);
    }
}
