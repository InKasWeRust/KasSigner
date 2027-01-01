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

//! The Waveshare's touch filter, the tracker and the flow together: its switch
//! in Settings, what a refused touch leaves alone, and the buttons held and
//! dragged, which it must not reach.

use kassigner_fw::ui::touch_filter::{self, Target};

use super::*;
use crate::card_files::each_held_question;
use crate::touch_fails::{accept, Loop, Reads, FILTER};

/// A unit with the Waveshare's Settings and a seed, on Home, its filter on.
fn unit(m: &mut Memory) -> Flow<'_, 6> {
    unit_starting(m, true)
}

/// The same, its filter on at the start or not.
fn unit_starting(m: &mut Memory, touch_filter: bool) -> Flow<'_, 6> {
    let mut f = Flow::new(
        m.lend(),
        Config {
            settings: &menu::SETTINGS_NO_AUDIO,
            touch_filter,
            ..config(&[])
        },
    );
    f.step(Event::Tick { now_us: 0 }, &mut Live);
    f.step(GOOD, &mut Live);
    for now_us in [0, VERIFIED_US, VERIFIED_US, HOME_US] {
        f.step(Event::Tick { now_us }, &mut Live);
    }
    load(&mut f, &seedqr());
    f.step(home_button(), &mut Live);
    assert_eq!(f.state(), State::Home);
    f
}

/// Where a target of the switch's screen is.
fn on(t: Target) -> (u16, u16) {
    point(tap_in(touch_filter::zone(SCALE, t).expect("on the screen")))
}

/// From Home to the switch's screen.
fn open(f: &mut Flow<'_, 6>) -> Output {
    f.step(card(3), &mut Live);
    f.step(item(&menu::SETTINGS_NO_AUDIO, 3), &mut Live)
}

/// Whether any of a zone is in the filter's rows.
fn in_the_rows(z: Zone) -> bool {
    z.y <= FILTER.bottom && z.y + z.height > FILTER.top
}

/// **Settings on the unit with a filter has its row, before About, and the
/// others' has none.**
#[test]
fn only_one_settings_menu_has_the_row() {
    let labels = |m: &menu::Menu| m.items.iter().map(|i| i.label).collect::<Vec<_>>();
    assert_eq!(
        labels(&menu::SETTINGS_NO_AUDIO),
        ["Display", "Camera", "SD Card", "Touch filter", "About"]
    );
    assert_eq!(
        labels(&menu::SETTINGS),
        ["Display", "Audio", "Camera", "SD Card", "About"]
    );
}

/// **The screen says whether it is on, and its button turns it off and on
/// again.** Nothing else is asked of the unit, Back returns to Settings
/// at the row's page, and Home goes home.
#[test]
fn the_switch_turns_the_filter_off_and_on() {
    let mut m = Memory::new();
    let mut f = unit(&mut m);
    assert!(f.touch_filter(), "on at the start");
    assert_eq!(open(&mut f).screen, Screen::TouchFilter { on: true });
    let (x, y) = on(Target::Switch);
    for on in [false, true, false] {
        let out = f.touch(Event::Tap { x, y });
        assert_eq!(out.screen, Screen::TouchFilter { on });
        assert_eq!(out.command, None);
        assert_eq!(f.touch_filter(), on);
    }
    // Off its targets, and a finger that only lands: nothing.
    f.touch(Event::Tap { x: 160, y: 120 });
    f.step(Event::Press { x, y }, &mut Live);
    assert_eq!((f.state(), f.touch_filter()), (State::TouchFilter, false));
    f.step(back_button(), &mut Live);
    assert_eq!(
        f.state(),
        State::Menu {
            menu: MenuId::Settings,
            page: 0
        }
    );
    let out = f.step(item(&menu::SETTINGS_NO_AUDIO, 3), &mut Live);
    assert_eq!(out.screen, Screen::TouchFilter { on: false }, "kept");
    f.step(home_button(), &mut Live);
    assert_eq!(f.state(), State::Home);
    assert!(!f.touch_filter());
}

/// **A unit built to start with the filter off does, and the switch still turns
/// it on**: a quick tap in the rows opens the Seeds card at first, and not once
/// it is on. After a wipe without a restart it is still on.
#[test]
fn a_unit_can_start_with_the_filter_off() {
    let seeds = brand::zone(SCALE, brand::Target::Card(1));
    let at = (seeds.x + 20, 120);
    let mut m = Memory::new();
    let carried = {
        let mut f = unit_starting(&mut m, false);
        assert!(!f.touch_filter(), "off at the start");
        let mut l = Loop::new(&f, Loop::filtered());
        l.tap(&mut f, at);
        assert!(matches!(f.state(), State::Seeds { .. }), "a quick tap, off");
        f.step(home_button(), &mut Live);

        assert_eq!(open(&mut f).screen, Screen::TouchFilter { on: false });
        l.tap(&mut f, on(Target::Switch));
        assert!(f.touch_filter(), "turned on");
        f.step(home_button(), &mut Live);
        l.tap(&mut f, at);
        assert_eq!(f.state(), State::Home, "a quick tap, on");

        let now_us = f.now_us() + IDLE_WIPE_US;
        f.step(Event::Tick { now_us }, &mut Live);
        f.wiped().expect("the idle wipe has run")
    };
    let off = Config {
        touch_filter: false,
        ..config(&[])
    };
    let mut f: Flow<'_, 6> = Flow::new(m.lend(), off);
    f.after_wipe(carried);
    assert!(f.touch_filter(), "as it was before the wipe");
}

/// **After a wipe without a restart it stays as it was**, on or off.
#[test]
fn a_wipe_leaves_the_switch_as_it_was() {
    for filter in [true, false] {
        let mut m = Memory::new();
        let carried = {
            let mut f = unit(&mut m);
            if !filter {
                open(&mut f);
                let (x, y) = on(Target::Switch);
                f.touch(Event::Tap { x, y });
                f.step(home_button(), &mut Live);
            }
            assert_eq!(f.touch_filter(), filter);
            let now_us = f.now_us() + IDLE_WIPE_US;
            f.step(Event::Tick { now_us }, &mut Live);
            f.wiped().expect("the idle wipe has run")
        };
        let mut f: Flow<'_, 6> = Flow::new(m.lend(), config(&[]));
        assert!(f.touch_filter(), "a start's");
        f.after_wipe(carried);
        assert_eq!(f.touch_filter(), filter);
    }
}

/// **It takes effect at once**: on Home, the Seeds card opens in the rows to a
/// quick tap with the filter off, and only to a longer one with it on.
#[test]
fn the_switch_takes_effect_at_once() {
    let seeds = brand::zone(SCALE, brand::Target::Card(1));
    let at = (seeds.x + 20, 120);
    assert!(seeds.contains(at.0, at.1), "the card reaches the rows");
    let mut m = Memory::new();
    let mut f = unit(&mut m);
    let mut l = Loop::new(&f, Loop::filtered());
    l.tap(&mut f, at);
    assert_eq!(f.state(), State::Home, "quick, on");

    open(&mut f);
    l.tap(&mut f, on(Target::Switch));
    assert!(!f.touch_filter(), "a quick tap turns it off");
    f.step(home_button(), &mut Live);
    l.tap(&mut f, at);
    assert!(matches!(f.state(), State::Seeds { .. }), "quick, off");
    f.step(home_button(), &mut Live);

    open(&mut f);
    l.tap(&mut f, on(Target::Switch));
    assert!(f.touch_filter(), "and on");
    f.step(home_button(), &mut Live);
    l.tap(&mut f, at);
    assert_eq!(f.state(), State::Home, "quick, on again");
    l.run(&mut f, 205, Reads::Finger(at));
    assert_eq!(f.state(), State::Home, "nothing until it lifts");
    l.run(&mut f, 50, Reads::Empty);
    assert!(matches!(f.state(), State::Seeds { .. }), "200 ms, on");
}

/// **A touch refused in the rows does not put off the idle wipe**, quick ones
/// and sliding ones all through the four minutes; with the filter off, or
/// elsewhere, or taken as a tap, one does.
#[test]
fn a_refused_touch_does_not_put_off_the_idle_wipe() {
    // Home's gap between the cards' columns: a tap there does nothing.
    let gap = |y| (160, y);
    for (what, filter, ms, y, slides, wiped) in [
        ("quick", true, 50, 120, false, true),
        ("sliding", true, 400, 120, true, true),
        ("a tap", true, 210, 120, false, false),
        ("quick, off", false, 50, 120, false, false),
        ("quick, elsewhere", true, 50, 60, false, false),
    ] {
        let mut m = Memory::new();
        let mut f = unit(&mut m);
        if !filter {
            open(&mut f);
            let (x, y) = on(Target::Switch);
            f.touch(Event::Tap { x, y });
            f.step(home_button(), &mut Live);
        }
        f.touch(Event::Tap { x: 160, y: 60 });
        let from = f.now_us();
        let mut l = Loop::new(&f, Loop::filtered());
        // One every ten seconds, the last well before the four minutes.
        for i in 1..=23u64 {
            l.now_us = from + i * 10_000_000;
            l.run(&mut f, ms, Reads::Finger(gap(y)));
            if slides {
                l.run(&mut f, 50, Reads::Finger((190, y)));
            }
            l.run(&mut f, 50, Reads::Empty);
        }
        assert_eq!(f.seed_count(), 1, "{what}: not yet");
        let now_us = from + IDLE_WIPE_US;
        f.step(Event::Tick { now_us }, &mut Live);
        assert_eq!(f.seed_count() == 0, wiped, "{what}");
    }
}

/// **A screen that changes under a finger in the rows is not tapped by it**: a
/// refusal gives way to Home under one on where a card will be.
#[test]
fn a_screen_that_comes_up_under_a_touch_in_the_rows_is_not_tapped() {
    let seeds = brand::zone(SCALE, brand::Target::Card(1));
    let at = (seeds.x + 20, 120);
    let mut m = Memory::new();
    let mut f = unit(&mut m);
    f.step(scan(), &mut Live);
    f.step(Event::CameraLost, &mut Live);
    assert!(matches!(f.state(), State::Refused(_)), "{:?}", f.state());
    let mut l = Loop::new(&f, Loop::filtered());
    // The first tick starts its time.
    l.run(&mut f, 5, Reads::Empty);
    l.now_us += REFUSED_US - 300_000;
    l.run(&mut f, 1_000, Reads::Finger(at));
    assert_eq!(f.state(), State::Home, "it came up under the finger");
    l.run(&mut f, 100, Reads::Empty);
    assert_eq!(f.state(), State::Home, "and was not tapped");
    l.run(&mut f, 300, Reads::Finger(at));
    l.run(&mut f, 100, Reads::Empty);
    assert!(
        matches!(f.state(), State::Seeds { .. }),
        "the next one counts"
    );
}

/// **No button held or dragged lies in the rows**, nor any on the switch's
/// screen: Home's logo, the answer the held questions share, and the tuning
/// screen's track, on both camera modules' knobs.
#[test]
fn nothing_held_or_dragged_lies_in_the_rows() {
    let logo = brand::zone(SCALE, brand::Target::Logo);
    assert!(!in_the_rows(logo), "{logo:?}");
    let answer = dialog::zone(SCALE, dialog::Target::Accept).unwrap();
    assert!(!in_the_rows(answer), "{answer:?}");
    for (knobs, auto) in (1..=8).flat_map(|n| [(n, false), (n, true)]) {
        if let Some(track) = camtune::zone(SCALE, knobs, auto, camtune::Target::Track) {
            assert!(!in_the_rows(track), "{track:?}");
        }
    }
    for t in [
        Target::Nav(Nav::Back),
        Target::Nav(Nav::Home),
        Target::Switch,
    ] {
        let z = touch_filter::zone(SCALE, t).unwrap();
        assert!(!in_the_rows(z), "{t:?} {z:?}");
    }
}

/// **The holds work with the filter on**: Home's logo, a seed's delete, a
/// backup's delete, the format and a save with no password, each held for its
/// time, with the lift and a slide off before it doing nothing.
#[test]
fn the_holds_work_with_the_filter_on() {
    let logo = point(tap_in(brand::zone(SCALE, brand::Target::Logo)));
    let mut m = Memory::new();
    let mut f = unit(&mut m);
    let mut l = Loop::new(&f, Loop::filtered());
    l.run(&mut f, WIPE_HOLD_US / 1_000 - 500, Reads::Finger(logo));
    l.run(&mut f, 1_000, Reads::Empty);
    assert_eq!(f.seed_count(), 1, "the logo, lifted early");
    l.run(&mut f, WIPE_HOLD_US / 1_000 + 100, Reads::Finger(logo));
    assert_eq!((f.state(), f.seed_count()), (State::Wiped, 0));

    let at = accept();
    for ending in [Reads::Empty, Reads::Finger((160, 120)), Reads::Finger(at)] {
        each_held_question(|name, f, _| {
            let mut l = Loop::new(f, Loop::filtered());
            l.tap(f, at);
            l.commands.clear();
            let asked = f.state();
            l.run(f, HOLD_US / 1_000 - 500, Reads::Finger(at));
            assert_eq!(l.commands, [], "{name}");
            assert_eq!(f.seed_count(), 1, "{name}");
            l.run(f, 600, ending);
            let done = match name {
                "DELETE SEED?" => f.seed_count() == 0,
                "a save with no password" => {
                    matches!(f.state(), State::BackupSealing { .. })
                        || l.commands == [Command::Card(Job::Write)]
                }
                _ => l.commands.len() == 1,
            };
            let held = matches!(ending, Reads::Finger(p) if p == at);
            assert_eq!(done, held, "{name}, {ending:?}, from {asked:?}");
        });
    }
}

/// **The camera's slider works with the filter on**: it follows the finger,
/// also one that goes up over the rows and comes back.
#[test]
fn the_camera_slider_works_with_the_filter_on() {
    let mut m = Memory::new();
    let mut f = unit(&mut m);
    f.step(card(3), &mut Live);
    f.step(item(&menu::SETTINGS_NO_AUDIO, 1), &mut Live);
    assert!(matches!(f.state(), State::CameraTune { .. }));
    let track = camtune::zone(SCALE, KNOBS.len(), true, camtune::Target::Track).unwrap();
    let y = track.y + 5;
    let mut l = Loop::new(&f, Loop::filtered());
    let set = |l: &mut Loop| match l.commands.drain(..).next_back() {
        Some(Command::Tune { value, .. }) => Some(value),
        None => None,
        other => panic!("{other:?}"),
    };
    l.run(&mut f, 50, Reads::Finger((track.x + track.width - 1, y)));
    let top = set(&mut l).expect("set where it landed");
    l.run(&mut f, 50, Reads::Finger((track.x + track.width / 2, y)));
    let middle = set(&mut l).expect("dragged");
    l.run(&mut f, 50, Reads::Finger((track.x + track.width / 2, 120)));
    assert_eq!(set(&mut l), None, "off the track, over the rows");
    l.run(&mut f, 50, Reads::Finger((track.x, y)));
    assert_eq!(set(&mut l), Some(0), "back on it");
    assert!(top > middle && middle > 0, "{top} {middle}");
}
