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

//! A touch panel that stops answering, the tracker and the flow together as
//! the binary's loop joins them: what the finger did meanwhile was not seen,
//! so nothing it held is done and nothing it left is tapped.

use kassigner_fw::flow::Carried;
use kassigner_fw::touch::{Action, Filter, Held, Tracker};
use kassigner_hal::input::{Error, Event as Contact, Point, State as Panel};

use super::*;
use crate::card_files::{each_held_question, hold_of};

/// The Waveshare's touch filter, with the values its crate gives it.
pub(crate) const FILTER: Filter = Filter {
    top: 104,
    bottom: 134,
    still_px: 6,
    shortest_us: 200_000,
};

/// A unit's tracker, and its panel's touch filter if it has one.
pub(crate) type Touches = (Tracker, Option<Filter>);

/// The loop's part: a tick, then one read of the panel, every five
/// milliseconds.
pub(crate) struct Loop {
    tracker: Tracker,
    filter: Option<Filter>,
    pub(crate) now_us: u64,
    /// What the flow asked for since last looked at.
    pub(crate) commands: Vec<Command>,
    /// What the flow was told of touches since last looked at.
    pub(crate) heard: Vec<Action>,
    /// What a full wipe hands to the flow after it, until that one is up.
    wiped: Option<Carried>,
}

/// What the panel answers over a stretch.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Reads {
    Finger((u16, u16)),
    /// A finger a controller has only just seen, or a phantom.
    Landing((u16, u16)),
    Empty,
    Failed,
    /// One failed, one empty, in turn.
    FailedAndEmpty,
    /// A finger there, one read in five failed.
    FingerFailing((u16, u16)),
}

impl Loop {
    /// Each unit's: the P4's, the M5's and the Waveshare's.
    pub(crate) fn units() -> [Touches; 3] {
        [
            (Tracker::new(), None),
            (Tracker::trusting_first_report(), None),
            Self::filtered(),
        ]
    }

    /// The Waveshare's.
    pub(crate) fn filtered() -> Touches {
        (Tracker::new(), Some(FILTER))
    }

    pub(crate) fn new<const N: usize>(f: &Flow<'_, N>, (tracker, filter): Touches) -> Self {
        Self {
            tracker,
            filter,
            // Past the time some questions wait before they take a touch.
            now_us: f.now_us() + SETTLE_US,
            commands: Vec::new(),
            heard: Vec::new(),
            wiped: None,
        }
    }

    /// `reads` until a full wipe, which ends the pass it runs in.
    pub(crate) fn until_wiped<const N: usize>(&mut self, f: &mut Flow<'_, N>, reads: Reads) {
        for _ in 0..2_000 {
            self.run(f, 5, reads);
            if self.wiped.is_some() {
                return;
            }
        }
        panic!("no wipe in ten seconds of {reads:?}, on {:?}", f.state());
    }

    /// The new flow in the wiped one's place, the tracker kept.
    pub(crate) fn take_over<const N: usize>(&mut self, f: &mut Flow<'_, N>) {
        f.after_wipe(self.wiped.take().expect("a wipe has run"));
        self.tracker.wiped();
        self.commands.clear();
        self.heard.clear();
    }

    fn pass<const N: usize>(&mut self, f: &mut Flow<'_, N>, read: Result<Panel, Error>) {
        self.now_us += 5_000;
        let now_us = self.now_us;
        self.commands
            .extend(f.step(Event::Tick { now_us }, &mut Live).command);
        if let Some(carried) = f.wiped() {
            self.wiped = Some(carried);
            return;
        }
        let filter = self.filter.filter(|_| f.touch_filter());
        self.tracker.set_filter(filter);
        self.tracker.shows(&f.state(), false);
        let action = match read {
            Ok(state) => self.tracker.read(state, now_us),
            Err(_) => self.tracker.failed(now_us),
        };
        self.heard
            .extend(action.filter(|a| a.events().next().is_some()));
        for event in action.into_iter().flat_map(Action::events) {
            self.commands.extend(f.step(event, &mut Live).command);
        }
    }

    /// `ms` milliseconds of `reads`.
    pub(crate) fn run<const N: usize>(&mut self, f: &mut Flow<'_, N>, ms: u64, reads: Reads) {
        let reported = |(x, y), event| Ok(Panel::One(Point { x, y, event }));
        let finger = |at| reported(at, Contact::Contact);
        for i in 0..ms / 5 {
            let read = match reads {
                Reads::Finger(at) => finger(at),
                Reads::Landing(at) => reported(at, Contact::PressDown),
                Reads::Empty => Ok(Panel::Idle),
                Reads::Failed => Err(Error::Io),
                Reads::FailedAndEmpty if i % 2 == 0 => Err(Error::Io),
                Reads::FailedAndEmpty => Ok(Panel::Idle),
                Reads::FingerFailing(_) if i % 5 == 0 => Err(Error::Io),
                Reads::FingerFailing(at) => finger(at),
            };
            self.pass(f, read);
        }
    }

    /// A finger down and up at `at` with the panel working.
    pub(crate) fn tap<const N: usize>(&mut self, f: &mut Flow<'_, N>, at: (u16, u16)) {
        self.run(f, 50, Reads::Finger(at));
        self.run(f, 50, Reads::Empty);
    }
}

/// Where the answer that acts is on a dialog.
pub(crate) fn accept() -> (u16, u16) {
    point(answer(dialog::Target::Accept))
}

/// **A hold whose finger the panel lost does nothing.** Each of the four
/// held questions, armed, a finger down on its answer for half a second, and
/// then the panel failing: for good, or until it answers again, the finger
/// lifted or still there, or failing now and then after the lift. Each ends
/// as a lift the panel saw does, with nothing done.
#[test]
fn a_hold_the_panel_lost_is_cancelled() {
    use Reads::{Empty, Failed, FailedAndEmpty, Finger};
    let at = accept();
    let after: [(&str, &[(u64, Reads)]); 5] = [
        ("a lift seen", &[(5_000, Empty)]),
        ("failing for good", &[(5_000, Failed)]),
        ("lifted, then answering", &[(300, Failed), (5_000, Empty)]),
        (
            "still down, then answering",
            &[(300, Failed), (5_000, Finger(at)), (100, Empty)],
        ),
        ("lifted, failing now and then", &[(5_000, FailedAndEmpty)]),
    ];
    for touches in Loop::units() {
        let mut seen = Vec::new();
        for (what, reads) in after {
            let mut ends = Vec::new();
            each_held_question(|name, f, _| {
                let mut l = Loop::new(f, touches);
                l.tap(f, at);
                l.commands.clear();
                l.run(f, 500, Finger(at));
                for &(ms, r) in reads {
                    l.run(f, ms, r);
                }
                assert_eq!(l.commands, [], "{name}, {what}");
                assert_eq!(f.seed_count(), 1, "{name}, {what}");
                ends.push(f.state());
            });
            seen.push((what, ends));
        }
        for (what, ends) in &seen {
            assert_eq!(*ends, seen[0].1, "{what}");
        }
    }
}

/// **A failed read now and then does not end a hold**: one in five for the
/// whole of it, and each question's work is done.
#[test]
fn a_failed_read_does_not_end_a_hold() {
    let at = accept();
    for touches in Loop::units() {
        each_held_question(|name, f, _| {
            let mut l = Loop::new(f, touches);
            l.tap(f, at);
            l.commands.clear();
            l.run(f, HOLD_US / 1_000 + 100, Reads::FingerFailing(at));
            let done = match name {
                "DELETE SEED?" => f.seed_count() == 0,
                "a backup's delete" => l.commands == [Command::Card(Job::Delete)],
                "the format" => l.commands == [Command::Card(Job::Format)],
                "a save with no password" => {
                    matches!(f.state(), State::BackupSealing { .. })
                        || l.commands == [Command::Card(Job::Write)]
                }
                other => panic!("{other}"),
            };
            assert!(done, "{name}: {:?} {:?}", f.state(), l.commands);
        });
    }
}

/// **The logo's hold is lost the same way**: no wipe by the time alone, and
/// the next hold, read whole but for a failed read now and then, wipes.
#[test]
fn a_logo_hold_the_panel_lost_wipes_nothing() {
    let z = brand::zone(SCALE, brand::Target::Logo);
    let at = (z.x + z.width / 2, z.y + z.height / 2);
    for touches in Loop::units() {
        for back in [Reads::Failed, Reads::Empty, Reads::Finger(at)] {
            let mut m = Memory::new();
            let mut f: Flow<'_, 1> = seeded(&mut m);
            let mut l = Loop::new(&f, touches);
            l.run(&mut f, 500, Reads::Finger(at));
            l.run(&mut f, 300, Reads::Failed);
            l.run(&mut f, WIPE_HOLD_US / 1_000 + 500, back);
            assert_eq!(f.state(), State::Home, "{back:?}");
            assert_eq!(f.seed_count(), 1, "{back:?}");
            l.run(&mut f, 100, Reads::Empty);

            l.run(&mut f, WIPE_HOLD_US / 1_000 + 100, Reads::FingerFailing(at));
            assert_eq!(f.state(), State::Wiped, "{back:?}");
            assert_eq!(f.seed_count(), 0, "{back:?}");
        }
    }
}

/// What the panel gives once it fails under a finger on the answer that
/// signs, at `at`: the finger slid off and lifted unseen, or still there and
/// lifting later, in its place or off it.
fn lost_on(at: (u16, u16)) -> [(&'static str, Vec<(u64, Reads)>); 4] {
    use Reads::{Empty, Failed, Finger};
    [
        ("lifted unseen", vec![(200, Failed), (200, Empty)]),
        (
            "still down on it",
            vec![(200, Failed), (300, Finger(at)), (200, Empty)],
        ),
        (
            "still down, slid off",
            vec![(200, Failed), (300, Finger((160, 100))), (200, Empty)],
        ),
        (
            "back on it",
            vec![
                (200, Failed),
                (100, Finger((160, 100))),
                (100, Finger(at)),
                (200, Empty),
            ],
        ),
    ]
}

/// **CONFIRM SEND? is not answered by a touch the panel lost**, wherever the
/// finger was: nothing is signed. A new touch on CONFIRM signs.
#[test]
fn a_touch_the_panel_lost_confirms_nothing() {
    let at = point(on_confirm(review::Target::Confirm));
    for touches in Loop::units() {
        for (what, reads) in lost_on(at) {
            let mut m = Memory::new();
            let mut f = reviewing(&mut m, &ours());
            while f.state() != State::Confirming {
                arrow(&mut f, RIGHT);
            }
            let mut l = Loop::new(&f, touches);
            l.run(&mut f, 100, Reads::Finger(at));
            for (ms, r) in reads {
                l.run(&mut f, ms, r);
                assert_eq!(f.state(), State::Confirming, "{what}");
                assert!(f.reply().is_empty(), "{what}");
            }
            l.tap(&mut f, at);
            assert!(!f.reply().is_empty(), "{what}: a new touch signs");
        }
    }
}

/// **Nor SIGN MESSAGE?**, the same way.
#[test]
fn a_touch_the_panel_lost_signs_no_message() {
    use kassigner_fw::ui::address as screen;
    let on = |t| tap_in(screen::zone(SCALE, false, true, t).expect("on the screen"));
    let at = accept();
    for touches in Loop::units() {
        for (what, reads) in lost_on(at) {
            let mut m = Memory::new();
            let mut f: Flow<'_, 6> = seeded(&mut m);
            sign_message(&mut f, 0);
            type_message(&mut f, "Hello Kaspa!");
            f.step(on(screen::Target::Index), &mut Live);
            f.step(on(screen::Target::Address), &mut Live);
            assert_eq!(f.state(), State::MessageConfirm);
            let mut l = Loop::new(&f, touches);
            l.run(&mut f, 100, Reads::Finger(at));
            for (ms, r) in reads {
                l.run(&mut f, ms, r);
                assert_eq!(f.state(), State::MessageConfirm, "{what}");
                assert_eq!(f.signature_text(), "", "{what}");
            }
            l.tap(&mut f, at);
            assert!(!f.signature_text().is_empty(), "{what}: a new touch signs");
        }
    }
}

/// **Moving off the panel changes nothing.** On screens that take a finger
/// where it goes down, moves or lifts, a finger put down all over, and lost:
/// no value moves, no page turns, no command goes out, and the screen stays
/// as the finger going down left it, nothing on it lit.
#[test]
fn a_touch_lost_anywhere_changes_nothing() {
    fn settings<const N: usize>(f: &mut Flow<'_, N>, row: usize) {
        f.step(card(3), &mut Live);
        f.step(item(&menu::SETTINGS, row), &mut Live);
    }
    type Open = fn(&mut Flow<'_, 1>);
    let screens: [(&str, Open); 9] = [
        ("Home", |_| {}),
        ("Settings", |f| {
            f.step(card(3), &mut Live);
        }),
        ("Display", |f| settings(f, 0)),
        ("Audio", |f| settings(f, 1)),
        ("Camera", |f| {
            settings(f, 2);
            // Made up, as in `camera_tunes_the_sensor`.
            let read = [0x58, 0x00, 0x96, 0x14, 0x40, 0x44, 0x38];
            let tuned = Event::Tuned {
                values: &read,
                auto: Some(true),
            };
            f.step(tuned, &mut Live);
        }),
        ("Seeds", |f| {
            f.step(card(1), &mut Live);
        }),
        ("a keyboard", |f| {
            sign_message(f, 0);
        }),
        ("a review's first page", |f| {
            f.step(scan(), &mut Live);
            deliver(f, &ours());
        }),
        ("a review's second page", |f| {
            f.step(scan(), &mut Live);
            deliver(f, &ours());
            arrow(f, RIGHT);
        }),
    ];
    let units = [(Tracker::new(), None), Loop::filtered()];
    for ((name, open), touches) in screens.into_iter().flat_map(|s| units.map(|u| (s, u))) {
        let mut m = Memory::new();
        let mut f: Flow<'_, 1> = seeded(&mut m);
        open(&mut f);
        let mut l = Loop::new(&f, touches);
        for y in (4..SIZE.height).step_by(16) {
            for x in (4..SIZE.width).step_by(16) {
                l.run(&mut f, 15, Reads::Finger((x, y)));
                let now_us = l.now_us;
                let before = (f.state(), f.step(Event::Tick { now_us }, &mut Live).screen);
                l.commands.clear();
                l.run(&mut f, 60, Reads::Failed);
                l.run(&mut f, 40, Reads::Empty);
                let now_us = l.now_us;
                let after = (f.state(), f.step(Event::Tick { now_us }, &mut Live).screen);
                assert_eq!(after, before, "{name} at {x}, {y}");
                assert_eq!(l.commands, [], "{name} at {x}, {y}");
            }
        }
    }
}

// ── Touches read while a camera frame is slow to come ───────────────────────

/// What [`Held`] took while a frame was on its way, handed to the flow once
/// it is let go, as the loop does.
fn release<const N: usize>(f: &mut Flow<'_, N>, actions: &[Action]) {
    let mut held = Held::default();
    for &a in actions {
        held.push(a);
    }
    for event in held.take().flat_map(Action::events) {
        f.step(event, &mut Live);
    }
}

/// A finger already down that lifts, then two quick taps, in one wait: one
/// report more than there is room for, the last tap's lift.
fn one_too_many(at: (u16, u16), first: (u16, u16), last: (u16, u16)) -> [Action; 5] {
    let down = |(x, y)| Action::Down { x, y };
    let up = |(x, y)| Action::Up { x, y };
    [up(at), down(first), up(first), down(last), up(last)]
}

/// Ticks for `ms` milliseconds with nothing touching.
fn wait<const N: usize>(f: &mut Flow<'_, N>, ms: u64) {
    let from = f.now_us();
    for t in (0..=ms).step_by(5) {
        let now_us = from + t * 1_000;
        f.step(Event::Tick { now_us }, &mut Live);
    }
}

/// **A tap on Home's logo whose lift found no room starts no wipe.** The
/// scanner stalled on a frame: a finger lifts from it, taps Back, and taps
/// where the logo will be. Back is taken and the unit is Home; the last tap
/// is lost whole.
#[test]
fn a_lost_tap_on_the_logo_wipes_nothing() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = seeded(&mut m);
    f.step(scan(), &mut Live);
    assert_eq!(f.state(), State::Scanning);
    let logo = point(tap_in(brand::zone(SCALE, brand::Target::Logo)));
    release(
        &mut f,
        &one_too_many((160, 120), point(back_button()), logo),
    );
    assert_eq!(f.state(), State::Home, "Back was taken");
    wait(&mut f, WIPE_HOLD_US / 1_000 + 500);
    assert_eq!(f.state(), State::Home);
    assert_eq!(f.seed_count(), 1);
}

/// **Nor does one start a hold on an armed question**, Delete or any other:
/// what came before it does what it did, and nothing is held or done.
#[test]
fn a_lost_tap_on_an_armed_question_holds_nothing() {
    let (at, nowhere) = (accept(), (160, 120));
    each_held_question(|name, f, _| {
        // The tap before it is the one that arms the question.
        release(f, &one_too_many(nowhere, at, at));
        assert_eq!(hold_of(f), Some((true, false)), "{name}: armed, not held");
        // And with it armed already.
        release(f, &one_too_many(nowhere, nowhere, at));
        assert_eq!(hold_of(f), Some((true, false)), "{name}: not held");
        wait(f, HOLD_US / 1_000 + 500);
        assert_eq!(hold_of(f), Some((true, false)), "{name}: nothing done");
        assert_eq!(f.seed_count(), 1, "{name}");
    });
}
