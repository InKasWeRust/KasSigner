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

//! Where a touch lands, and which touches count.

use kassigner_fw::flow;
use kassigner_fw::touch::{
    in_sight, Action, Filter, Held, Tracker, Zone, CONFIRM_US, OFF_PANEL, RELEASE_US,
};
use kassigner_hal::input::{Edges, Event, Point, State};

/// A point, as a controller reports one.
fn p(x: u16, y: u16, event: Event) -> Point {
    Point { x, y, event }
}

/// A zone contains its own edges correctly.
#[test]
fn a_zone_is_half_open() {
    let z = Zone::new(10, 20, 4, 2);
    assert!(z.contains(10, 20), "top left is inside");
    assert!(z.contains(13, 21), "bottom right is inside");
    assert!(!z.contains(14, 21), "one past the right is not");
    assert!(!z.contains(13, 22), "one past the bottom is not");
    assert!(!z.contains(9, 20));
}

/// A zone whose edge overflows contains nothing.
#[test]
fn an_overflowing_zone_contains_nothing() {
    let z = Zone::new(u16::MAX - 1, 0, 4, 4);
    assert!(
        !z.contains(u16::MAX, 1),
        "no wrapping to the left of the screen"
    );
    assert!(!z.contains(0, 0));
}

/// Feed a tracker reads a millisecond apart and collect what it says. An
/// `Idle` is a lift: the panel then reads empty for the release time.
fn follow(reads: &[State]) -> Vec<Action> {
    let mut t = Tracker::new();
    let mut now = 0u64;
    let mut out = Vec::new();
    for &s in reads {
        now += 1_000;
        out.extend(t.read(s, now));
        if s == State::Idle {
            now += RELEASE_US;
            out.extend(t.read(s, now));
        }
    }
    out
}

/// **A read or two with no finger is not a lift.** Empty for less than the
/// release time, then the finger back: one touch, one tap at the end, the
/// hold not cut short.
#[test]
fn an_empty_read_mid_touch_is_not_a_lift() {
    let mut t = Tracker::new();
    let held = State::One(p(200, 200, Event::Contact));
    assert_eq!(t.read(held, 0), Some(Action::Down { x: 200, y: 200 }));
    assert_eq!(t.read(State::Idle, 1_000), None);
    assert_eq!(t.read(State::Idle, 1_000 + RELEASE_US - 1), None, "not yet");
    assert_eq!(t.read(held, 1_000 + RELEASE_US), None, "the same touch");
    assert_eq!(t.read(State::Idle, 50_000), None);
    assert_eq!(
        t.read(State::Idle, 50_000 + RELEASE_US),
        Some(Action::Up { x: 200, y: 200 }),
        "lifted once it stays empty"
    );
}

/// **The Waveshare's phantom is ignored.** One `PressDown` at the same
/// point, read once or for a few reads unchanged, then gone: nothing lit,
/// nothing tapped.
#[test]
fn a_report_that_never_changes_is_not_a_finger() {
    let ghost = State::One(p(319, 175, Event::PressDown));
    assert_eq!(
        follow(&[ghost, State::Idle]),
        [Action::Ignored { x: 319, y: 175 }]
    );
    assert_eq!(
        follow(&[ghost, ghost, ghost, State::Idle]),
        [Action::Ignored { x: 319, y: 175 }]
    );
}

/// **A phantom repeated for less than [`CONFIRM_US`] is still ignored.**
#[test]
fn a_report_shorter_than_the_confirm_time_is_not_a_finger() {
    let mut t = Tracker::new();
    let ghost = State::One(p(319, 175, Event::PressDown));
    let mut now = 0;
    while now < CONFIRM_US {
        assert_eq!(t.read(ghost, now), None, "at {now} us");
        now += 1_000;
    }
    assert_eq!(t.read(State::Idle, now), None);
    assert_eq!(
        t.read(State::Idle, now + RELEASE_US),
        Some(Action::Ignored { x: 319, y: 175 })
    );
}

/// **A finger held still that the controller goes on calling `PressDown`
/// is a finger once it has stayed [`CONFIRM_US`]**: the provisioned M5's
/// quick tap, 17 ms of `PressDown` and nothing else, taps.
#[test]
fn a_still_press_that_stays_is_a_finger() {
    let mut t = Tracker::new();
    let still = State::One(p(150, 215, Event::PressDown));
    assert_eq!(t.read(still, 0), None);
    assert_eq!(t.read(still, CONFIRM_US - 1), None, "not yet");
    assert_eq!(
        t.read(still, CONFIRM_US),
        Some(Action::Down { x: 150, y: 215 })
    );
    assert_eq!(t.read(still, 17_000), None, "said once");
    assert_eq!(t.read(State::Idle, 17_200), None);
    assert_eq!(
        t.read(State::Idle, 17_200 + RELEASE_US),
        Some(Action::Up { x: 150, y: 215 })
    );
}

/// **A tracker trusting first reports takes a single `PressDown` read as a
/// tap**: the M5's, whose quick tap the signer can catch in one read. The
/// default tracker ignores the same read.
#[test]
fn a_trusting_tracker_taps_on_a_single_read() {
    let once = State::One(p(77, 177, Event::PressDown));
    let mut t = Tracker::trusting_first_report();
    assert_eq!(t.read(once, 0), Some(Action::Down { x: 77, y: 177 }));
    assert_eq!(t.read(State::Idle, 20_000), None);
    assert_eq!(
        t.read(State::Idle, 20_000 + RELEASE_US),
        Some(Action::Up { x: 77, y: 177 })
    );
    let mut d = Tracker::new();
    assert_eq!(d.read(once, 0), None);
    assert_eq!(d.read(State::Idle, 20_000), None);
    assert_eq!(
        d.read(State::Idle, 20_000 + RELEASE_US),
        Some(Action::Ignored { x: 77, y: 177 })
    );
}

/// A tap as the M5 and the Waveshare report one: `PressDown`, `Contact` at
/// the next scan, then nothing. Confirmed at the change, lifted where last
/// seen.
#[test]
fn a_press_that_the_controller_follows_is_a_finger() {
    let down = State::One(p(150, 215, Event::PressDown));
    let held = State::One(p(150, 215, Event::Contact));
    assert_eq!(
        follow(&[down, down, held, held, State::Idle]),
        [
            Action::Down { x: 150, y: 215 },
            Action::Up { x: 150, y: 215 }
        ]
    );
}

/// A finger that went down while the loop was drawing is first read in
/// `Contact`, or already lifting: confirmed on that first read.
#[test]
fn a_touch_first_seen_in_contact_is_a_finger() {
    let held = State::One(p(127, 82, Event::Contact));
    assert_eq!(
        follow(&[held, State::Idle]),
        [Action::Down { x: 127, y: 82 }, Action::Up { x: 127, y: 82 }]
    );
    let lifting = State::One(p(30, 233, Event::LiftUp));
    assert_eq!(
        follow(&[lifting, State::Idle]),
        [Action::Down { x: 30, y: 233 }, Action::Up { x: 30, y: 233 }]
    );
}

/// A confirmed finger reports each new point once and lifts from the last;
/// confirming reports where it landed, even if it has moved.
#[test]
fn a_finger_is_followed_where_it_moves() {
    let reads = [
        State::One(p(85, 219, Event::PressDown)),
        State::One(p(80, 219, Event::Contact)),
        State::One(p(80, 219, Event::Contact)),
        State::One(p(67, 219, Event::Contact)),
        State::One(p(67, 219, Event::LiftUp)),
        State::Idle,
        State::Idle,
    ];
    assert_eq!(
        follow(&reads),
        [
            Action::Down { x: 85, y: 219 },
            Action::Moved { x: 67, y: 219 },
            Action::Up { x: 67, y: 219 }
        ]
    );
}

/// Idle with nothing followed says nothing, and a new touch after a lift is
/// a new touch.
#[test]
fn touches_are_separate() {
    let a = State::One(p(10, 10, Event::Contact));
    let b = State::One(p(200, 100, Event::PressDown));
    assert_eq!(
        follow(&[State::Idle, a, State::Idle, State::Idle, b, State::Idle]),
        [
            Action::Down { x: 10, y: 10 },
            Action::Up { x: 10, y: 10 },
            Action::Ignored { x: 200, y: 100 }
        ]
    );
}

/// The P4's reads (where the finger is, or none) turned into presses and
/// lifts by [`Edges`], into the tracker.
fn follow_p4(reads: &[(u64, Option<(u16, u16)>)]) -> Vec<Action> {
    let mut edges = Edges::new();
    let mut t = Tracker::new();
    let mut out = Vec::new();
    for &(now, at) in reads {
        out.extend(t.read(edges.read(at), now));
    }
    out
}

/// **A P4 tap read only once is still a tap**: its press, then its lift on
/// the next read, two reports that differ, confirmed on the second.
#[test]
fn a_p4_tap_read_once_is_a_tap() {
    let release = 2_000 + RELEASE_US;
    assert_eq!(
        follow_p4(&[
            (0, Some((30, 233))),
            (1_000, None),
            (2_000, None),
            (release, None)
        ]),
        [Action::Down { x: 30, y: 233 }, Action::Up { x: 30, y: 233 }]
    );
}

/// **A P4 read with no finger mid-hold is not a lift either**: the lift
/// and press around it stay one touch, one tap at the end.
#[test]
fn a_p4_empty_read_mid_hold_is_not_a_lift() {
    let a = Some((200, 200));
    let release = 6_000 + RELEASE_US;
    assert_eq!(
        follow_p4(&[
            (0, a),
            (1_000, a),
            (2_000, None),
            (3_000, None),
            (4_000, a),
            (5_000, None),
            (6_000, None),
            (release, None),
        ]),
        [
            Action::Down { x: 200, y: 200 },
            Action::Up { x: 200, y: 200 }
        ]
    );
}

// ── A panel that cannot be read ─────────────────────────────────────────────

/// Both trackers: the M5's, which trusts a first report, and the others'.
fn trackers() -> [Tracker; 2] {
    [Tracker::new(), Tracker::trusting_first_report()]
}

/// Failed reads every five milliseconds over `from..to`, in milliseconds,
/// and what each said, with when.
fn fail(t: &mut Tracker, from: u64, to: u64) -> Vec<(u64, Action)> {
    (from..to)
        .step_by(5)
        .filter_map(|ms| t.failed(ms * 1_000).map(|a| (ms, a)))
        .collect()
}

/// The panel read empty over `from..to`, the same way.
fn empty(t: &mut Tracker, from: u64, to: u64) -> Vec<(u64, Action)> {
    (from..to)
        .step_by(5)
        .filter_map(|ms| t.read(State::Idle, ms * 1_000).map(|a| (ms, a)))
        .collect()
}

/// A finger as a controller holds one down.
fn finger(x: u16, y: u16) -> State {
    State::One(p(x, y, Event::Contact))
}

const GONE: Action = Action::Moved {
    x: OFF_PANEL.0,
    y: OFF_PANEL.1,
};

/// **A touch the panel can no longer read is over**: said once to have moved
/// off the panel when the reads have failed for the release time, then
/// nothing, not even its lift. The touch after it is a touch like any other.
#[test]
fn a_touch_whose_reads_fail_goes_off_the_panel_once() {
    for mut t in trackers() {
        assert_eq!(
            t.read(finger(10, 10), 0),
            Some(Action::Down { x: 10, y: 10 })
        );
        assert_eq!(fail(&mut t, 5, 200), [(35, GONE)], "30 ms after the first");
        assert_eq!(empty(&mut t, 200, 400), [], "its lift taps nothing");
        assert_eq!(
            t.read(finger(50, 60), 400_000),
            Some(Action::Down { x: 50, y: 60 })
        );
        assert_eq!(
            empty(&mut t, 405, 500),
            [(435, Action::Up { x: 50, y: 60 })]
        );
    }
}

/// **A finger still down when the panel answers again is not a new touch**,
/// nor is a move of it one, until the panel has read empty as for any lift.
#[test]
fn a_finger_down_when_the_panel_recovers_counts_for_nothing() {
    for mut t in trackers() {
        t.read(finger(10, 10), 0);
        assert_eq!(fail(&mut t, 5, 100), [(35, GONE)]);
        for (ms, x) in [(100, 10), (105, 10), (120, 11), (200, 90)] {
            assert_eq!(t.read(finger(x, 10), ms * 1_000), None, "{ms} ms");
        }
        // An empty read or two is still no lift, and failing again says
        // nothing again.
        assert_eq!(empty(&mut t, 205, 230), []);
        assert_eq!(t.read(finger(90, 10), 230_000), None, "the same finger");
        assert_eq!(fail(&mut t, 235, 300), []);
        assert_eq!(t.read(finger(90, 10), 300_000), None);
        assert_eq!(empty(&mut t, 305, 340), [], "and its lift taps nothing");
        assert_eq!(
            t.read(finger(20, 20), 340_000),
            Some(Action::Down { x: 20, y: 20 })
        );
    }
}

/// **A failed read is not a lift, nor is any run of them shorter than the
/// release time**: the finger goes on, and lifts where it is.
#[test]
fn reads_that_fail_for_less_end_nothing() {
    for mut t in trackers() {
        t.read(finger(10, 10), 0);
        assert_eq!(t.failed(5_000), None, "one");
        assert_eq!(t.read(finger(10, 10), 10_000), None);
        assert_eq!(t.failed(20_000), None);
        assert_eq!(t.failed(20_000 + RELEASE_US - 1), None, "just short");
        assert_eq!(t.read(finger(10, 10), 50_000), None);
        assert_eq!(t.failed(55_000), None, "counted from its own first");
        assert_eq!(
            t.read(finger(12, 10), 60_000),
            Some(Action::Moved { x: 12, y: 10 })
        );
        assert_eq!(empty(&mut t, 65, 200), [(95, Action::Up { x: 12, y: 10 })]);
    }
}

/// **An unconfirmed touch is dropped with nothing said**, and what is left
/// of it is not a finger when the panel answers again.
#[test]
fn an_unconfirmed_touch_whose_reads_fail_is_dropped() {
    let mut t = Tracker::new();
    let phantom = State::One(p(300, 120, Event::PressDown));
    assert_eq!(t.read(phantom, 0), None);
    assert_eq!(fail(&mut t, 5, 100), []);
    assert_eq!(t.read(finger(300, 120), 100_000), None, "the same touch");
    assert_eq!(t.read(finger(301, 120), 150_000), None);
    assert_eq!(empty(&mut t, 155, 190), [], "not even as ignored");
    assert_eq!(
        t.read(finger(20, 20), 190_000),
        Some(Action::Down { x: 20, y: 20 })
    );
}

/// **Failed and empty reads mixed.** Failures too short to end a touch do
/// not hold up its lift. Empty reads on the two sides of a longer one do not
/// add up to a lift: a finger may have been down between them.
#[test]
fn failed_and_empty_reads_mix() {
    for mut t in trackers() {
        t.read(finger(10, 10), 0);
        let mut said = Vec::new();
        for ms in (5..60).step_by(5) {
            let now = ms * 1_000;
            let a = if ms % 10 == 0 {
                t.failed(now)
            } else {
                t.read(State::Idle, now)
            };
            said.extend(a.map(|a| (ms, a)));
        }
        assert_eq!(said, [(35, Action::Up { x: 10, y: 10 })], "a lift");

        t.read(finger(10, 10), 100_000);
        assert_eq!(t.read(State::Idle, 105_000), None);
        assert_eq!(fail(&mut t, 110, 145), [(140, GONE)]);
        assert_eq!(t.read(State::Idle, 145_000), None);
        assert_eq!(t.read(finger(10, 10), 150_000), None, "not lifted yet");
        assert_eq!(t.read(State::Idle, 155_000), None);
        assert_eq!(fail(&mut t, 160, 200), []);
        assert_eq!(t.read(State::Idle, 200_000), None);
        assert_eq!(t.read(finger(10, 10), 205_000), None, "nor now");
        assert_eq!(empty(&mut t, 210, 245), []);
        assert_eq!(
            t.read(finger(10, 10), 245_000),
            Some(Action::Down { x: 10, y: 10 })
        );
    }
}

/// With no finger down a failing panel says nothing, and a finger there when
/// it answers again is a touch, as one first seen late is.
#[test]
fn a_panel_failing_with_no_finger_says_nothing() {
    for mut t in trackers() {
        assert_eq!(fail(&mut t, 0, 100), []);
        assert_eq!(
            t.read(finger(10, 10), 100_000),
            Some(Action::Down { x: 10, y: 10 })
        );
    }
}

/// Off the panel is in no zone, so on no target.
#[test]
fn off_the_panel_is_in_no_zone() {
    let (x, y) = OFF_PANEL;
    assert!(!Zone::new(0, 0, u16::MAX, u16::MAX).contains(x, y));
    assert!(!Zone::new(u16::MAX, u16::MAX, 0, 0).contains(x, y));
}

/// The P4's reads go through [`Edges`], which a failed one does not reach: a
/// finger lifted while its panel failed is reported as a lift at the last
/// point once the panel answers, and taps nothing.
#[test]
fn a_p4_lift_the_panel_lost_is_not_a_tap() {
    let mut edges = Edges::new();
    let mut t = Tracker::new();
    let mut said = Vec::new();
    for ms in 0..20 {
        said.extend(t.read(edges.read(Some((100, 200))), ms * 1_000));
    }
    assert_eq!(said, [Action::Down { x: 100, y: 200 }]);
    assert_eq!(fail(&mut t, 20, 100), [(50, GONE)]);
    for ms in 100..200 {
        assert_eq!(t.read(edges.read(None), ms * 1_000), None, "{ms} ms");
    }
    let next = t.read(edges.read(Some((10, 20))), 200_000);
    assert_eq!(next, None, "a press not confirmed yet");
    let next = t.read(edges.read(Some((10, 20))), 201_000);
    assert_eq!(next, Some(Action::Down { x: 10, y: 20 }), "then a finger");
}

// ── Touches nobody could see the answer to ──────────────────────────────────

const PRESS: flow::Event<'static> = flow::Event::Press { x: 1, y: 2 };
const DRAG: flow::Event<'static> = flow::Event::Drag { x: 3, y: 4 };
const TAP: flow::Event<'static> = flow::Event::Tap { x: 3, y: 4 };

/// Which of `events` count, each with whether the unit is dark, from a unit
/// where no touch began unseen.
fn seen(events: &[(flow::Event<'_>, bool)]) -> Vec<bool> {
    let mut blind = false;
    events
        .iter()
        .map(|(e, dark)| in_sight(e, *dark, &mut blind))
        .collect()
}

/// **A touch that begins in the dark counts for nothing, its lift in the
/// light included.** The next one counts whole.
#[test]
fn a_touch_begun_in_the_dark_counts_for_nothing() {
    assert_eq!(
        seen(&[
            (PRESS, true),
            (DRAG, true),
            (DRAG, false),
            (TAP, false),
            (PRESS, false),
            (DRAG, false),
            (TAP, false),
        ]),
        [false, false, false, false, true, true, true]
    );
}

/// In the light every touch counts, and in the dark none does, a whole one
/// included; one that began in the light counts no more once it goes dark.
#[test]
fn touches_count_only_in_the_light() {
    assert_eq!(
        seen(&[(PRESS, false), (DRAG, false), (TAP, false)]),
        [true; 3]
    );
    assert_eq!(
        seen(&[(PRESS, true), (DRAG, true), (TAP, true)]),
        [false; 3]
    );
    assert_eq!(
        seen(&[(PRESS, false), (DRAG, true), (DRAG, false), (TAP, false)]),
        [true, false, false, false]
    );
    // A lift in the dark, or one never seen: the next press counts at once.
    assert_eq!(
        seen(&[(PRESS, true), (TAP, true), (PRESS, false), (TAP, false)]),
        [false, false, true, true]
    );
}

/// As at start-up, a touch may have begun before the first screen: a lift
/// before any press is not a tap.
#[test]
fn a_lift_with_its_press_unseen_is_not_a_tap() {
    let mut blind = true;
    assert!(!in_sight(&TAP, false, &mut blind));
    assert!(in_sight(&PRESS, false, &mut blind));
    assert!(in_sight(&TAP, false, &mut blind));
}

// ── Touches read while a frame is on its way ────────────────────────────────

const DOWN: Action = Action::Down { x: 1, y: 1 };
const UP: Action = Action::Up { x: 9, y: 9 };

fn moved(x: u16) -> Action {
    Action::Moved { x, y: 0 }
}

/// What comes out of a [`Held`] that took `actions`; empty after.
fn held(actions: &[Action]) -> Vec<Action> {
    let mut h = Held::default();
    for &a in actions {
        h.push(a);
    }
    let out: Vec<Action> = h.take().collect();
    assert_eq!(h.take().count(), 0, "nothing left");
    for &a in actions {
        h.push(a);
    }
    let again: Vec<Action> = h.take().collect();
    assert_eq!(again, out, "emptied, it holds as before");
    out
}

/// **A press and its lift arrive, in order, however many moves came
/// between**: only the last move is kept.
#[test]
fn a_press_and_its_lift_arrive_however_many_moves() {
    let mut actions = vec![DOWN];
    actions.extend((0..100).map(moved));
    actions.push(UP);
    assert_eq!(held(&actions), [DOWN, moved(99), UP]);
    assert_eq!(held(&[DOWN, UP]), [DOWN, UP]);
    assert_eq!(held(&[]), []);
}

/// When full, a press, a lift or a last move lands over a move held before
/// it, the rest in order; with no move to give way, it is dropped.
#[test]
fn a_full_hold_gives_up_a_move() {
    assert_eq!(
        held(&[DOWN, moved(1), UP, DOWN, moved(2), UP]),
        [DOWN, UP, DOWN, UP],
        "two taps, both whole"
    );
    assert_eq!(
        held(&[moved(1), UP, DOWN, moved(2), UP]),
        [moved(1), UP, DOWN, UP],
        "the last move gives way first"
    );
    assert_eq!(held(&[DOWN, UP, DOWN, UP, DOWN]), [DOWN, UP, DOWN, UP]);
}

/// **A touch the panel lost is never left standing for want of room**: when
/// what says it is over cannot be held, or gives way, its press goes too, as
/// nothing would ever end it. Kept, a press on Home's logo would run on to
/// the wipe with no finger there.
#[test]
fn a_lost_touch_with_no_room_takes_its_press_with_it() {
    assert_eq!(held(&[UP, DOWN, UP, DOWN, GONE]), [UP, DOWN, UP]);
    assert_eq!(
        held(&[DOWN, UP, DOWN, UP, DOWN, GONE]),
        [DOWN, UP, DOWN, UP],
        "its press found no room either"
    );
    assert_eq!(
        held(&[DOWN, moved(1), UP, DOWN, GONE]),
        [DOWN, UP, DOWN, GONE],
        "a move gives way first"
    );
    let next = Action::Down { x: 7, y: 7 };
    assert_eq!(
        held(&[DOWN, UP, DOWN, GONE, next, UP]),
        [DOWN, UP, next, UP],
        "both make room for the next tap"
    );
}

/// **A lift that finds no room takes its press with it**: a quick tap is lost
/// whole, never half, and what came before it arrives as it was.
#[test]
fn a_lift_with_no_room_takes_its_press_with_it() {
    assert_eq!(held(&[UP, DOWN, UP, DOWN, UP]), [UP, DOWN, UP]);
    let next = Action::Down { x: 7, y: 7 };
    assert_eq!(
        held(&[UP, DOWN, UP, DOWN, UP, next]),
        [UP, DOWN, UP, next],
        "and leaves room for the finger down after it"
    );
    assert_eq!(
        held(&[DOWN, UP, DOWN, UP, DOWN, UP]),
        [DOWN, UP, DOWN, UP],
        "its press found no room either"
    );
}

/// **A tap in the filter's rows is held whole or not at all**, being one
/// action, and lands over a move as anything else does.
#[test]
fn a_filtered_tap_is_held_whole_or_not_at_all() {
    let tap = Action::Tap { x: 7, y: 7 };
    assert_eq!(held(&[DOWN, UP, tap]), [DOWN, UP, tap]);
    assert_eq!(
        held(&[DOWN, moved(1), UP, DOWN, tap]),
        [DOWN, UP, DOWN, tap]
    );
    assert_eq!(held(&[DOWN, UP, DOWN, UP, tap]), [DOWN, UP, DOWN, UP]);
}

/// The same for every run of up to four touches, each lifted at once, moved
/// and lifted, lost, or moved and lost, the first of them perhaps begun
/// before: a press held is always followed by how its touch ended, if it
/// has, and what is held is in the order it came.
#[test]
fn a_press_held_never_outlives_its_touch() {
    for run in 0..2 * 4usize.pow(4) {
        let (begun, mut kinds) = (run % 2 == 1, run / 2);
        let mut actions = Vec::new();
        let mut touches = Vec::new();
        for i in 0..4u16 {
            let down = Action::Down { x: i, y: 1 };
            if i > 0 || !begun {
                actions.push(down);
            }
            let kind = kinds % 4;
            kinds /= 4;
            if kind % 2 == 1 {
                actions.push(moved(i));
            }
            let end = if kind < 2 {
                Action::Up { x: i, y: 2 }
            } else {
                GONE
            };
            actions.push(end);
            touches.push((down, end));
        }
        for n in 0..=actions.len() {
            let came = &actions[..n];
            let out = held(came);
            let mut rest = came.iter();
            assert!(
                out.iter().all(|a| rest.any(|b| b == a)),
                "{came:?} in another order: {out:?}"
            );
            for (down, end) in &touches {
                let Some(i) = out.iter().position(|a| a == down) else {
                    continue;
                };
                let ended = came.iter().skip_while(|b| *b != down).any(|b| b == end);
                let after = out[i + 1..]
                    .iter()
                    .find(|a| **a == GONE || !matches!(a, Action::Moved { .. }));
                if ended {
                    assert_eq!(after, Some(end), "{came:?} as {out:?}");
                }
            }
        }
    }
}

// ── The filter: rows where a panel reports touches nobody made ──────────────

/// A filter as a board's crate gives one, with the Waveshare's values.
const FILTER: Filter = Filter {
    top: 104,
    bottom: 134,
    still_px: 6,
    shortest_us: 200_000,
};

const HOME: flow::State = flow::State::Home;

/// The Waveshare's tracker with the filter on, Home on the screen.
fn filtering() -> Tracker {
    let mut t = Tracker::new();
    t.set_filter(Some(FILTER));
    t.shows(&HOME, false);
    t
}

/// Reads every five milliseconds, from the first to the last, both in, at
/// where `at` says the finger is; what each said.
fn hold(t: &mut Tracker, from: u64, to: u64, at: impl Fn(u64) -> (u16, u16)) -> Vec<Action> {
    (from..=to)
        .step_by(5)
        .filter_map(|ms| {
            let (x, y) = at(ms);
            t.read(finger(x, y), ms * 1_000)
        })
        .collect()
}

/// All that is said of one touch reported from 0 to `ms`, its lift included.
fn touch(t: &mut Tracker, ms: u64, at: impl Fn(u64) -> (u16, u16)) -> Vec<Action> {
    let mut said = hold(t, 0, ms, at);
    said.extend(empty(t, ms + 5, ms + 100).into_iter().map(|(_, a)| a));
    said
}

/// **In the filter's rows a still touch of 200 ms is a tap, one just under is
/// nothing**, and there is no longest time. Nothing is said before it is over,
/// then its press and its lift in one, where it landed.
#[test]
fn a_still_touch_in_the_rows_is_a_tap_once_long_enough() {
    let tap = [Action::Tap { x: 90, y: 120 }];
    for ms in [200, 205, 1_000, 60_000] {
        let mut t = filtering();
        assert_eq!(hold(&mut t, 0, ms, |_| (90, 120)), [], "{ms} ms, down");
        let lifted = empty(&mut t, ms + 5, ms + 100);
        assert_eq!(lifted, [(ms + 35, tap[0])], "{ms} ms, once it is over");
    }
    for ms in [0, 5, 195] {
        assert_eq!(touch(&mut filtering(), ms, |_| (90, 120)), [], "{ms} ms");
    }
    // To the microsecond, from the first report to the last.
    for (last, said) in [(199_999, None), (200_000, Some(tap[0]))] {
        let mut t = filtering();
        assert_eq!(t.read(finger(90, 120), 0), None);
        assert_eq!(t.read(finger(90, 120), last), None);
        // The time it reads empty is not part of it.
        assert_eq!(t.read(State::Idle, last + 1), None);
        assert_eq!(t.read(State::Idle, last + 1 + RELEASE_US), said, "{last}");
    }
}

/// **Six pixels from where it landed is still, seven is not**, across and
/// down, either way, and coming back does not mend it. Out of the rows but
/// within six pixels is still.
#[test]
fn a_touch_in_the_rows_may_move_six_pixels() {
    for (x, y, still) in [
        (96, 120, true),
        (84, 120, true),
        (90, 126, true),
        (90, 114, true),
        (96, 126, true),
        (97, 120, false),
        (83, 120, false),
        (90, 127, false),
        (90, 113, false),
    ] {
        let mut t = filtering();
        let said = touch(&mut t, 400, |ms| if ms == 200 { (x, y) } else { (90, 120) });
        let want: &[Action] = if still {
            &[Action::Tap { x: 90, y: 120 }]
        } else {
            &[]
        };
        assert_eq!(said, want, "to {x}, {y} and back");
    }
    // Measured from where it landed, not from the last place.
    let creep = |ms: u64| (90 + (ms / 50) as u16, 120);
    assert_eq!(touch(&mut filtering(), 400, creep), []);
    let out = touch(&mut filtering(), 400, |ms| {
        (90, if ms < 100 { 134 } else { 140 })
    });
    assert_eq!(out, [Action::Tap { x: 90, y: 134 }]);
}

/// **The rows are 104 to 134, both in**: a row either side, a quick tap is one
/// as before.
#[test]
fn the_rows_are_both_in() {
    for y in [104, 134] {
        assert_eq!(touch(&mut filtering(), 100, |_| (90, y)), [], "row {y}");
    }
    for y in [103, 135] {
        assert_eq!(
            touch(&mut filtering(), 100, |_| (90, y)),
            [Action::Down { x: 90, y }, Action::Up { x: 90, y }],
            "row {y}"
        );
    }
}

/// An empty read or two is no lift there either: one touch, timed whole.
#[test]
fn an_empty_read_does_not_end_a_touch_in_the_rows() {
    let mut t = filtering();
    assert_eq!(hold(&mut t, 0, 100, |_| (90, 120)), []);
    assert_eq!(empty(&mut t, 105, 130), []);
    assert_eq!(hold(&mut t, 130, 200, |_| (90, 120)), []);
    let lifted = empty(&mut t, 205, 300);
    assert_eq!(lifted, [(235, Action::Tap { x: 90, y: 120 })]);
}

/// **The screen changed, or went dark, under a touch in the rows: it is no
/// tap**, though it stays, and though the first screen or the light comes
/// back. The next touch is one like any other. A screen of the same kind is no
/// change, as the flow has it.
#[test]
fn a_screen_that_changes_under_a_touch_in_the_rows_ends_it() {
    let other = flow::State::Scanning;
    // The fourth is also how the loop says a unit that went dark and was lit
    // again between two reads.
    let changes: [&[(flow::State, bool)]; 5] = [
        &[(other, false)],
        &[(other, false), (HOME, false)],
        &[(HOME, true)],
        &[(HOME, true), (HOME, false)],
        &[(other, true)],
    ];
    for change in changes {
        let mut t = filtering();
        assert_eq!(hold(&mut t, 0, 250, |_| (90, 120)), []);
        for (state, dark) in change {
            t.shows(state, *dark);
        }
        assert_eq!(hold(&mut t, 255, 800, |_| (90, 120)), []);
        assert_eq!(empty(&mut t, 805, 900), [], "{change:?}");
        // The light back, if it went.
        t.shows(&HOME, false);
        assert_eq!(hold(&mut t, 900, 1_100, |_| (90, 120)), []);
        assert_eq!(
            empty(&mut t, 1_105, 1_200),
            [(1_135, Action::Tap { x: 90, y: 120 })],
            "after {change:?}"
        );
    }
    // One that began in the dark, the light back within the same pass.
    let mut t = filtering();
    t.shows(&HOME, true);
    assert_eq!(hold(&mut t, 0, 5, |_| (90, 120)), []);
    t.shows(&HOME, false);
    assert_eq!(hold(&mut t, 10, 400, |_| (90, 120)), []);
    assert_eq!(empty(&mut t, 405, 500), []);

    let mut t = filtering();
    let searching = |next| flow::State::Searching {
        next,
        stop: 200,
        ask: false,
        kcc3: false,
    };
    t.shows(&searching(1), false);
    assert_eq!(hold(&mut t, 0, 200, |_| (90, 120)), []);
    t.shows(&searching(2), false);
    let lifted = empty(&mut t, 205, 300);
    assert_eq!(lifted, [(235, Action::Tap { x: 90, y: 120 })]);
}

/// Whether a read is of a touch to be judged, for the time it is given: one
/// that begins in the rows, until it is over, wherever it is read, and no
/// other.
#[test]
fn only_touches_that_begin_in_the_rows_are_judged() {
    let mut t = filtering();
    assert!(!t.judges(State::Idle));
    assert!(!t.judges(finger(90, 60)));
    assert!(t.judges(finger(90, 120)));
    t.read(finger(90, 120), 0);
    t.set_filter(None);
    assert!(t.judges(finger(90, 60)) && t.judges(State::Idle));
    empty(&mut t, 5, 100);
    assert!(!t.judges(finger(90, 120)), "over, and the filter off");
    t.read(finger(90, 60), 100_000);
    t.set_filter(Some(FILTER));
    assert!(!t.judges(finger(90, 120)), "one that crosses them");
}

/// Elsewhere a screen that changes is the flow's to notice, as before.
#[test]
fn a_screen_that_changes_ends_no_touch_outside_the_rows() {
    let mut t = filtering();
    let mut said = hold(&mut t, 0, 100, |_| (90, 60));
    t.shows(&flow::State::Scanning, false);
    t.shows(&flow::State::Scanning, true);
    said.extend(empty(&mut t, 105, 200).into_iter().map(|(_, a)| a));
    assert_eq!(
        said,
        [Action::Down { x: 90, y: 60 }, Action::Up { x: 90, y: 60 }]
    );
}

/// **The panel lost under a touch in the rows: it is no tap**, and nothing is
/// said, no slide off the panel either, as no press was. Failures shorter than
/// the release time end nothing.
#[test]
fn a_panel_lost_under_a_touch_in_the_rows_ends_it() {
    let mut t = filtering();
    assert_eq!(hold(&mut t, 0, 250, |_| (90, 120)), []);
    assert_eq!(fail(&mut t, 255, 300), []);
    assert_eq!(hold(&mut t, 300, 600, |_| (90, 120)), [], "still there");
    assert_eq!(empty(&mut t, 605, 700), []);

    // For good: it reads empty when the panel answers again.
    assert_eq!(hold(&mut t, 700, 950, |_| (90, 120)), []);
    assert_eq!(fail(&mut t, 955, 1_000), []);
    assert_eq!(empty(&mut t, 1_000, 1_100), []);

    let mut t = filtering();
    assert_eq!(hold(&mut t, 0, 100, |_| (90, 120)), []);
    assert_eq!(fail(&mut t, 105, 135), [], "under the release time");
    assert_eq!(hold(&mut t, 135, 200, |_| (90, 120)), []);
    let lifted = empty(&mut t, 205, 300);
    assert_eq!(lifted, [(235, Action::Tap { x: 90, y: 120 })]);
}

/// Where a finger is, by the millisecond.
type Path = fn(u64) -> (u16, u16);

/// **A touch that begins outside the rows is what it was with no filter**: a
/// quick tap, a hold, and a drag into the rows, across them and out again,
/// read by read.
#[test]
fn a_touch_outside_the_rows_is_as_before() {
    let paths: [(&str, u64, Path); 5] = [
        ("a tap", 50, |_| (90, 60)),
        ("a hold", 6_000, |_| (90, 20)),
        ("a drag", 400, |ms| (20 + (ms / 5) as u16, 200)),
        ("a drag across the rows", 400, |ms| {
            (90, 60 + (ms / 4) as u16)
        }),
        ("a drag that stops in them", 900, |ms| {
            (90, 60 + (ms.min(200) / 4) as u16 + 10)
        }),
    ];
    for (what, ms, at) in paths {
        let (mut on, mut off) = (filtering(), Tracker::new());
        let said = touch(&mut off, ms, at);
        assert!(said.len() >= 2, "{what}: {said:?}");
        assert_eq!(touch(&mut on, ms, at), said, "{what}");
    }
}

/// **With the filter off, the rows are as any other**, for both trackers: what
/// every unit's gives, and the M5's and the P4's always.
#[test]
fn with_no_filter_the_rows_are_as_any_other() {
    for mut t in trackers() {
        assert_eq!(
            touch(&mut t, 20, |_| (90, 120)),
            [Action::Down { x: 90, y: 120 }, Action::Up { x: 90, y: 120 }]
        );
        let slid = touch(&mut t, 20, |ms| (90 + 10 * u16::from(ms > 10), 120));
        assert_eq!(slid[1], Action::Moved { x: 100, y: 120 });
    }
}

/// **The switch takes effect at the next touch, never in the middle of one.**
#[test]
fn the_switch_waits_for_the_touch_under_way() {
    // Off under a finger: still judged. Then a quick tap counts.
    let mut t = filtering();
    assert_eq!(hold(&mut t, 0, 50, |_| (90, 120)), []);
    t.set_filter(None);
    assert_eq!(hold(&mut t, 55, 100, |_| (90, 120)), []);
    assert_eq!(empty(&mut t, 105, 200), []);
    assert_eq!(hold(&mut t, 200, 250, |_| (90, 120)).len(), 1);
    // On under that one: still a touch as any other. Then a quick one is not.
    t.set_filter(Some(FILTER));
    let up = Action::Up { x: 90, y: 120 };
    assert_eq!(empty(&mut t, 255, 350), [(285, up)]);
    assert_eq!(hold(&mut t, 350, 400, |_| (90, 120)), []);
    assert_eq!(empty(&mut t, 405, 500), []);
}

/// What each action means to the flow: a tap in the filter's rows is its press
/// and its lift, at the same point.
#[test]
fn a_filtered_tap_is_a_press_and_a_lift() {
    use flow::Event::{Drag, Press, Tap};
    let (x, y) = (90, 120);
    let events = |a: Action| a.events().collect::<Vec<_>>();
    assert!(matches!(
        events(Action::Tap { x, y })[..],
        [Press { x: 90, y: 120 }, Tap { x: 90, y: 120 }]
    ));
    let down = events(Action::Down { x, y });
    assert!(matches!(down[..], [Press { x: 90, y: 120 }]));
    let up = events(Action::Up { x, y });
    assert!(matches!(up[..], [Tap { x: 90, y: 120 }]));
    let slid = events(Action::Moved { x, y });
    assert!(matches!(slid[..], [Drag { x: 90, y: 120 }]));
    assert!(events(Action::Ignored { x, y }).is_empty());
}
