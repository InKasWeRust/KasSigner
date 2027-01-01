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

//! The two wipes: Home's logo held, and four minutes untouched.

use super::*;

// ── The two wipes ──────────────────────────────────────────────────────────

/// A finger on Home's logo, down at `t`.
fn logo_down<const N: usize>(f: &mut Flow<'_, N>, t: u64) {
    f.step(Event::Tick { now_us: t }, &mut Live);
    let z = brand::zone(SCALE, brand::Target::Logo);
    f.step(
        Event::Press {
            x: z.x + z.width / 2,
            y: z.y + z.height / 2,
        },
        &mut Live,
    );
}

/// Home's logo held six seconds wipes every slot and the wallet in use,
/// silently while held; then WIPED, with the success sound, then Home. The
/// lift that ends the hold taps nothing.
#[test]
fn home_s_logo_held_six_seconds_wipes_everything() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = seeded(&mut m);
    let t = 10_000_000;
    logo_down(&mut f, t);
    let out = f.step(
        Event::Tick {
            now_us: t + WIPE_HOLD_US - 1,
        },
        &mut Live,
    );
    assert_eq!(out.screen, Screen::Home, "nothing shown while held");
    assert_eq!(f.seed_count(), 1);
    let out = f.step(
        Event::Tick {
            now_us: t + WIPE_HOLD_US,
        },
        &mut Live,
    );
    assert_eq!(out.screen, Screen::Wiped);
    assert_eq!(
        kassigner_fw::cues::for_step(&Screen::Home, &out.screen, false, false),
        Some(kassigner_fw::cues::Cue::Success)
    );
    assert_eq!(f.seed_count(), 0, "every slot");
    assert_eq!(f.fingerprint(), None, "no wallet in use");
    let z = brand::zone(SCALE, brand::Target::Logo);
    f.step(
        Event::Tap {
            x: z.x + z.width / 2,
            y: z.y + z.height / 2,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Wiped, "the lift taps nothing");
    first_tick(&mut f);
    f.step(
        Event::Tick {
            now_us: t + WIPE_HOLD_US + WIPED_US - 1,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Wiped);
    f.step(
        Event::Tick {
            now_us: t + WIPE_HOLD_US + WIPED_US,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Home);
    // A request now has no seed to be signed with.
    f.step(scan(), &mut Live);
    let req = ours();
    deliver(&mut f, &req);
    assert_eq!(f.state(), State::Refused(Refusal::NoWallet));
}

/// A hold lifted early or slid off the logo wipes nothing.
#[test]
fn a_logo_hold_cut_short_wipes_nothing() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = seeded(&mut m);
    let z = brand::zone(SCALE, brand::Target::Logo);
    let (x, y) = (z.x + z.width / 2, z.y + z.height / 2);

    let t = 10_000_000;
    logo_down(&mut f, t);
    f.step(
        Event::Tick {
            now_us: t + WIPE_HOLD_US / 2,
        },
        &mut Live,
    );
    f.step(Event::Tap { x, y }, &mut Live);
    f.step(
        Event::Tick {
            now_us: t + 2 * WIPE_HOLD_US,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Home, "lifted early");
    assert_eq!(f.seed_count(), 1);

    let t = t + 3 * WIPE_HOLD_US;
    logo_down(&mut f, t);
    let card = brand::zone(SCALE, brand::Target::Card(1));
    f.step(
        Event::Drag {
            x: card.x + card.width / 2,
            y: card.y + card.height / 2,
        },
        &mut Live,
    );
    f.step(
        Event::Tick {
            now_us: t + 2 * WIPE_HOLD_US,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Home, "slid off");
    assert_eq!(f.seed_count(), 1);
}

/// Four minutes untouched with a seed held wipes everything and goes home,
/// silently: a touch restarts the count, a camera left on is stopped, and
/// with nothing held nothing happens.
#[test]
fn four_minutes_untouched_wipes_everything() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = seeded(&mut m);
    let t = 10_000_000;
    f.step(Event::Tick { now_us: t }, &mut Live);
    // A tap on the header does nothing but is a touch.
    let header = brand::zone(SCALE, brand::Target::Header);
    f.step(tap_in(header), &mut Live);
    f.step(
        Event::Tick {
            now_us: t + IDLE_WIPE_US - 1,
        },
        &mut Live,
    );
    assert_eq!(f.seed_count(), 1);
    // Scanning, the camera on, untouched since.
    let out = f.step(scan(), &mut Live);
    assert_eq!(out.command, Some(Command::CameraOn));
    // The tap on Scan was a touch: four minutes from it.
    let at = t + IDLE_WIPE_US - 1;
    let out = f.step(
        Event::Tick {
            now_us: at + IDLE_WIPE_US - 1,
        },
        &mut Live,
    );
    assert_eq!(out.command, None);
    assert_eq!(f.state(), State::Scanning);
    let out = f.step(
        Event::Tick {
            now_us: at + IDLE_WIPE_US,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Home);
    assert_eq!(out.screen, Screen::Home);
    assert_eq!(out.command, Some(Command::CameraOff));
    assert_eq!(f.seed_count(), 0);
    assert_eq!(f.fingerprint(), None);

    // Nothing held: a menu left untouched stays.
    f.step(card(3), &mut Live);
    let settings = f.state();
    f.step(
        Event::Tick {
            now_us: at + 3 * IDLE_WIPE_US,
        },
        &mut Live,
    );
    assert_eq!(f.state(), settings);
}

/// **A scan left with some of its frames read is taken by the idle wipe,
/// with no seed held.** What frames carry is not known until the last one,
/// and another unit shows a seed's words in frames. Four minutes untouched:
/// the unit goes home and the camera off, which clears the frames. A scan
/// that has read nothing holds nothing, and stays.
#[test]
fn the_idle_wipe_takes_a_scan_left_part_read() {
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut mem, &[]);
    assert!(!f.holds_secret());

    // Nothing read: the scanner stays up, as before.
    f.step(scan(), &mut Live);
    let t = f.now_us();
    f.step(
        Event::Tick {
            now_us: t + 2 * IDLE_WIPE_US,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Scanning);
    assert!(!f.holds_secret());

    // One frame of three, then left: the four minutes count from that
    // frame, the scanner having been up longer already.
    f.step(
        Event::Progress {
            have: 1,
            total: 3,
            received: 0b1,
        },
        &mut Live,
    );
    assert!(f.holds_secret(), "frames read in part are held");
    // The set dropped, as when two transmissions mix: nothing is held, and
    // the scanner shows none read. Then a frame of the next one.
    let out = f.step(
        Event::Progress {
            have: 0,
            total: 0,
            received: 0,
        },
        &mut Live,
    );
    assert!(!f.holds_secret(), "a dropped set is not held");
    assert!(matches!(
        out.screen,
        Screen::Scanning {
            have: 0,
            total: 0,
            ..
        }
    ));
    f.step(
        Event::Progress {
            have: 1,
            total: 3,
            received: 0b1,
        },
        &mut Live,
    );
    assert!(f.holds_secret());
    let t = f.now_us();
    let out = f.step(
        Event::Tick {
            now_us: t + IDLE_WIPE_US - 1,
        },
        &mut Live,
    );
    assert_eq!(out.command, None);
    assert_eq!(f.state(), State::Scanning);
    let out = f.step(
        Event::Tick {
            now_us: t + IDLE_WIPE_US,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Home);
    assert_eq!(out.command, Some(Command::CameraOff));
    assert!(!f.holds_secret(), "and nothing is held on Home");

    // With a seed held the time still runs from the last touch: a first
    // frame a moment before it ends does not put the wipe off.
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = seeded(&mut mem);
    f.step(scan(), &mut Live);
    let t = f.now_us();
    f.step(
        Event::Tick {
            now_us: t + IDLE_WIPE_US - 1,
        },
        &mut Live,
    );
    f.step(
        Event::Progress {
            have: 1,
            total: 3,
            received: 0b1,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Scanning);
    let out = f.step(
        Event::Tick {
            now_us: t + IDLE_WIPE_US,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Home, "four minutes from the tap on Scan");
    assert_eq!(out.command, Some(Command::CameraOff));
    assert_eq!(f.seed_count(), 0);
}

/// The idle wipe lets a running job finish: a seed still opening when four
/// minutes pass opens, then is wiped on the tick after.
#[test]
fn the_idle_wipe_lets_a_seed_open_first() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 1> = booted(&mut m, &[]);
    f.step(scan(), &mut Live);
    f.step(Event::Code(&seedqr()), &mut Live);
    f.touch(answer(dialog::Target::Accept));
    f.step(no_passphrase(), &mut Live);
    assert!(matches!(f.state(), State::Opening { .. }));
    let late = HOME_US + IDLE_WIPE_US;
    let mut ticks = 0;
    while matches!(f.state(), State::Opening { .. }) {
        f.step(Event::Tick { now_us: late }, &mut Live);
        ticks += 1;
        assert!(ticks <= OPEN_STEPS + 1, "it opens");
    }
    assert!(matches!(f.state(), State::Seeds { .. }), "opened");
    assert_eq!(f.seed_count(), 1);
    f.step(Event::Tick { now_us: late + 1 }, &mut Live);
    assert_eq!(f.state(), State::Home);
    assert_eq!(f.seed_count(), 0);
}

/// The idle wipe takes what is typed with no seed held: a raw key half
/// typed and left four minutes is gone, the unit home.
#[test]
fn the_idle_wipe_takes_a_key_typed_with_no_seed() {
    let hex = private_hex(&wallet(), Path::receive(5));
    let mut mem = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut mem, &[]);
    let t = 10_000_000;
    f.step(Event::Tick { now_us: t }, &mut Live);
    raw_key_keyboard(&mut f);
    type_hex(&mut f, &hex[..20]);
    assert_eq!(f.state(), State::RawKey);
    assert_eq!(f.seed_count(), 0);

    f.step(
        Event::Tick {
            now_us: t + IDLE_WIPE_US - 1,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::RawKey);
    assert_eq!(f.typed().0, &hex[..20]);
    let out = f.step(
        Event::Tick {
            now_us: t + IDLE_WIPE_US,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Home);
    assert_eq!(out.screen, Screen::Home);
    assert_eq!(f.typed().0, "");
}

/// Four minutes from now with no touch: the wipe takes `what`, with no seed
/// loaded, and the unit is home holding nothing.
fn idle_wipe_takes(what: &str, f: &mut Flow<'_, 6>) -> kassigner_fw::flow::Output {
    assert_eq!(f.seed_count(), 0, "{what}: no seed loaded");
    let before = f.state();
    // The last touch, then the time.
    f.step(Event::Drag { x: 160, y: 1 }, &mut Live);
    let t = f.now_us();
    f.step(
        Event::Tick {
            now_us: t + IDLE_WIPE_US - 1,
        },
        &mut Live,
    );
    assert_eq!(f.state(), before, "{what}: not yet");
    let out = f.step(
        Event::Tick {
            now_us: t + IDLE_WIPE_US,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Home, "{what}: wiped");
    assert!(!f.holds_secret(), "{what}: still held");
    out
}

/// `text` typed twice, on the question that shows it: a scanned seed's
/// passphrase, or the `password` of a scanned kpub's file. No seed loaded.
fn at_use_typed(f: &mut Flow<'_, 6>, password: bool, text: &[u8]) {
    f.step(scan(), &mut Live);
    if password {
        f.step(Event::Code(ABANDON12_KPUB45.as_bytes()), &mut Live);
        f.touch(answer(dialog::Target::Cancel));
        f.step(Event::Card(Outcome::NextName(1)), &mut Live);
        press(f, keyboard::Key::Ok);
        f.step(Event::Card(Outcome::Exists(false)), &mut Live);
        encrypt_yes(f);
    } else {
        f.step(Event::Code(&seedqr()), &mut Live);
        f.touch(answer(dialog::Target::Accept));
    }
    for _ in 0..2 {
        type_on(f, text);
        press(f, keyboard::Key::Ok);
    }
    assert_eq!(f.state(), State::UseTyped { password });
    assert_eq!(f.typed().0.as_bytes(), text);
}

/// **The idle wipe takes every kind of secret with no seed loaded**: a seed
/// read and waiting on LOAD SEED?, a raw key on IMPORT KEY?, a password typed
/// once for a scanned kpub's file, words, dice rolls. What is only ever held
/// beside another of these is checked alone inside the flow's module.
#[test]
fn the_idle_wipe_takes_every_secret_with_no_seed_loaded() {
    use crate::seed_tools::{rolled, type_word, word_tool};

    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    f.step(scan(), &mut Live);
    f.step(Event::Code(&seedqr()), &mut Live);
    assert_eq!(f.state(), State::Loading);
    idle_wipe_takes("a seed waiting", &mut f);

    raw_key_keyboard(&mut f);
    type_hex(&mut f, &private_hex(&wallet(), Path::receive(5)));
    let out = f.step(hex_key(&f, keyboard::Key::Ok), &mut Live);
    settled(&mut f, out);
    assert_eq!(f.state(), State::RawKeyConfirm);
    idle_wipe_takes("a raw key waiting", &mut f);

    f.step(scan(), &mut Live);
    f.step(Event::Code(ABANDON12_KPUB45.as_bytes()), &mut Live);
    f.touch(answer(dialog::Target::Cancel));
    f.step(Event::Card(Outcome::NextName(1)), &mut Live);
    press(&mut f, keyboard::Key::Ok);
    f.step(Event::Card(Outcome::Exists(false)), &mut Live);
    encrypt_yes(&mut f);
    type_on(&mut f, b"Correct-Horse-9");
    press(&mut f, keyboard::Key::Ok);
    assert!(matches!(
        f.state(),
        State::BackupPassword { again: true, .. }
    ));
    assert_eq!(f.typed().0, "");
    idle_wipe_takes("a password typed once", &mut f);

    for password in [false, true] {
        at_use_typed(&mut f, password, b"Correct-Horse-9");
        idle_wipe_takes("what was typed twice, on its question", &mut f);
    }

    word_tool(&mut f, 2, 12);
    type_word(&mut f, "zebra");
    idle_wipe_takes("a word", &mut f);

    rolled(&mut f, 12, &[3]);
    assert_eq!(f.state(), State::Dice);
    idle_wipe_takes("a roll", &mut f);
}

/// **The idle wipe turns off what was on**: the seed's sampling, and the
/// camera's tuning with a seed loaded.
#[test]
fn the_idle_wipe_turns_off_the_sampling_and_the_tuning() {
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[Source::Camera, Source::Touch]);
    assert_eq!(new_seed(&mut f, &mut Live), Some(Command::SamplesOn));
    let out = idle_wipe_takes("a seed being made", &mut f);
    assert_eq!(out.command, Some(Command::SamplesOff));

    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = seeded(&mut m);
    f.step(card(3), &mut Live);
    let out = f.step(item(&menu::SETTINGS, 2), &mut Live);
    assert_eq!(out.command, Some(Command::TuneOn));
    let now_us = f.now_us() + IDLE_WIPE_US;
    let out = f.step(Event::Tick { now_us }, &mut Live);
    assert_eq!(f.state(), State::Home);
    assert_eq!(out.command, Some(Command::TuneOff));
}

// ── After a wipe the unit starts a new flow ────────────────────────────────

/// A full wipe says so once ([`Flow::wiped`]), and the flow that takes over
/// ([`Flow::after_wipe`]) holds nothing: on WIPED for its time when the
/// logo's hold wiped, then home; home at once after the idle wipe.
#[test]
fn a_wipe_hands_over_to_a_new_flow() {
    // By the logo: WIPED is on the screen.
    let mut m = Memory::new();
    let t = 10_000_000;
    let carried = {
        let mut f: Flow<'_, 1> = seeded(&mut m);
        assert!(f.wiped().is_none(), "nothing wiped yet");
        logo_down(&mut f, t);
        let out = f.step(
            Event::Tick {
                now_us: t + WIPE_HOLD_US,
            },
            &mut Live,
        );
        assert_eq!(out.screen, Screen::Wiped);
        let carried = f.wiped().expect("a wipe has run");
        assert!(f.wiped().is_none(), "said once");
        carried
    };
    let mut f: Flow<'_, 1> = Flow::new(m.lend(), config(&[]));
    f.after_wipe(carried);
    assert_eq!(f.state(), State::Wiped, "WIPED stays up");
    assert_eq!(f.seed_count(), 0);
    assert_eq!(f.fingerprint(), None);
    assert_eq!(f.now_us(), t + WIPE_HOLD_US, "the clock goes on");
    assert!(f.wiped().is_none(), "the new flow has wiped nothing");
    let out = first_tick(&mut f);
    assert_eq!(out.screen, Screen::Wiped);
    f.step(
        Event::Tick {
            now_us: t + WIPE_HOLD_US + WIPED_US - 1,
        },
        &mut Live,
    );
    assert_eq!(f.state(), State::Wiped);
    let out = f.step(
        Event::Tick {
            now_us: t + WIPE_HOLD_US + WIPED_US,
        },
        &mut Live,
    );
    assert_eq!(out.screen, Screen::Home);
    // It works as a flow does: a seed loads.
    load(&mut f, &seedqr());
    assert_eq!(f.seed_count(), 1);

    // By four minutes untouched: home, nothing shown.
    let mut m = Memory::new();
    let carried = {
        let mut f: Flow<'_, 1> = seeded(&mut m);
        let now = f.now_us();
        let out = f.step(
            Event::Tick {
                now_us: now + IDLE_WIPE_US,
            },
            &mut Live,
        );
        assert_eq!(out.screen, Screen::Home);
        f.wiped().expect("the idle wipe has run")
    };
    let mut f: Flow<'_, 1> = Flow::new(m.lend(), config(&[]));
    f.after_wipe(carried);
    assert_eq!(f.state(), State::Home);
    assert_eq!(f.seed_count(), 0);
    assert_eq!(first_tick(&mut f).screen, Screen::Home);
}

// ── Nothing of a seed is left in the flow's own memory ─────────────────────

/// A detector, not a proof. Reading padding and the bytes behind an empty
/// tag is outside what the language defines, so a pass does not show the
/// memory clean; a failure does show a secret left, and with the old
/// hand-offs these fail, at the place read on the v1.1.2 unit. The proof is
/// a read of a unit's memory after a wipe.
///
/// These read the flow's memory byte by byte, and bite only in an optimised
/// build, as the units' are: unoptimised, emptying a field writes all of it
/// from a temporary, which both hides a value left behind an emptied tag
/// and pastes whatever the stack held in its place. So they are built only
/// with optimisation, and run with `cargo test --release`.
#[cfg(not(debug_assertions))]
mod residue {
    use super::*;
    use crate::seed_tools::{on_dice, on_last, rolled, rolls_with_sixes, type_word, word_tool};

    /// The flow's own bytes, every one, padding and the places behind empty
    /// fields included: what a debugger reading the unit's memory sees.
    fn bytes_of<'a, const N: usize>(f: &'a Flow<'_, N>) -> &'a [u8] {
        let len = core::mem::size_of_val(f);
        // SAFETY: `f` is a live reference, so `len` bytes from it are mapped
        // for as long as it is borrowed. Reading padding and the bytes behind
        // an empty tag is not something the language defines, and this does
        // read them: that is the limit the module's note states, and why a
        // pass proves nothing.
        unsafe { core::slice::from_raw_parts(core::ptr::from_ref(f).cast::<u8>(), len) }
    }

    /// Where `needle` lies in the flow's bytes, if anywhere.
    fn trace<const N: usize>(f: &Flow<'_, N>, needle: &[u8]) -> Option<usize> {
        bytes_of(f).windows(needle.len()).position(|w| w == needle)
    }

    /// A mnemonic's words as the unit holds them: each word's number, sixteen
    /// bits, low byte first.
    fn held(words: &str) -> Vec<u8> {
        words
            .split(' ')
            .flat_map(|w| {
                bip39::word_to_index(w)
                    .expect("a word of the list")
                    .to_le_bytes()
            })
            .collect()
    }

    /// The test seed's words, as [`held`].
    fn seed_held() -> Vec<u8> {
        let m = mnemonic();
        let words: Vec<&str> = (0..m.len()).map(|i| m.word(i).unwrap()).collect();
        held(&words.join(" "))
    }

    /// Home's logo held to the wipe.
    fn wipe_by_logo<const N: usize>(f: &mut Flow<'_, N>) {
        let t = f.now_us() + 1_000_000;
        logo_down(f, t);
        let out = f.step(
            Event::Tick {
                now_us: t + WIPE_HOLD_US,
            },
            &mut Live,
        );
        assert_eq!(out.screen, Screen::Wiped);
    }

    /// **A saved backup's check leaves no copy of what it opened**, nor of the
    /// password, in the flow's memory, however it ends: opened, a wrong
    /// password, or left from the keyboard. The seed is where it was, in its
    /// slot, and nowhere else.
    #[test]
    fn a_saved_backup_s_check_leaves_no_copy_in_memory() {
        use crate::reopen::{at_question, p4, tick, to_opening, PASSWORD};
        let words = seed_held();
        let times = |f: &Flow<'_, 6>, needle: &[u8]| {
            let all = bytes_of(f).windows(needle.len());
            all.filter(|w| *w == needle).count()
        };
        for typed in [PASSWORD, b"Wrong-Horse-99", b"Left-Halfway-9"] {
            let mut sd = card_with(&[]);
            let mut m = p4();
            let mut f = seeded(&mut m);
            let held = times(&f, &words);
            assert!(held > 0, "in its slot");
            at_question(&mut f, &mut sd);
            assert_eq!(times(&f, PASSWORD), 0, "the save's password is gone");
            to_opening(&mut f, &mut sd, typed);
            assert_eq!(times(&f, typed), 1, "typed");
            tick(&mut f, 1);
            if typed == b"Left-Halfway-9" {
                f.touch(answer(dialog::Target::Cancel));
                run_job(&mut f, &mut sd, Job::Read);
                type_on(&mut f, typed);
                assert_eq!(times(&f, typed), 1, "typed");
                f.touch(back_button());
            }
            assert_eq!(times(&f, typed), 0, "the password");
            assert_eq!(times(&f, &words), held, "no other copy of the seed");
        }
    }

    /// **After a wipe the seed's words are nowhere in the flow's memory.** Not
    /// only in no field that says it holds one: a seed handed on from where it
    /// waited (a scan, New Seed, dice, typed words) once left its words in the
    /// place behind the emptied field, which both wipes passed over; read from
    /// a v1.1.2 unit's memory after WIPED, 20 December 2026.
    #[test]
    fn a_wipe_leaves_none_of_a_scanned_seed_s_words_in_memory() {
        let needle = seed_held();
        // By the logo.
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = seeded(&mut m);
        assert!(trace(&f, &needle).is_some(), "held while loaded");
        wipe_by_logo(&mut f);
        assert_eq!(trace(&f, &needle), None, "after the logo's wipe");

        // By four minutes untouched.
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = seeded(&mut m);
        let t = f.now_us();
        f.step(
            Event::Tick {
                now_us: t + IDLE_WIPE_US,
            },
            &mut Live,
        );
        assert_eq!(f.seed_count(), 0);
        assert_eq!(trace(&f, &needle), None, "after the idle wipe");
    }

    /// **A deleted seed leaves no key of its own in memory, public ones
    /// included.** Deleting is not the wipe: the flow lives on, so each place
    /// is cleared where it stands. The wallet in use was let go by writing an
    /// empty tag over it, which cleared the private keys as they dropped and
    /// left the rest: after DELETE SEED? a read of an M5 found its address
    /// keys, its chains' public keys and its fingerprint (20 December 2026).
    /// The pump's keys were never cleared by a delete at all.
    #[test]
    fn a_deleted_seed_leaves_none_of_its_keys_in_memory() {
        let w = wallet();
        let fingerprint = w.fingerprint().to_vec();
        let address = |p| w.signing_key(p).unwrap().x_only().to_vec();
        let first = address(Path::receive(0));
        let change = address(Path::change(0));
        let pumped = address(Path::receive(kassigner_fw::limits::RECEIVE_DEPTH));

        let mut m = Memory::new();
        {
            let mut f: Flow<'_, 6> = seeded(&mut m);
            // Idle at home: the pump derives a key a tick.
            for _ in 0..8 {
                let now_us = f.now_us();
                f.step(Event::Tick { now_us }, &mut Live);
            }
            assert!(trace(&f, &fingerprint).is_some(), "held while loaded");
            assert!(trace(&f, &first).is_some(), "held while loaded");
            assert!(trace(&f, &change).is_some(), "held while loaded");

            f.step(card(1), &mut Live);
            assert_eq!(f.state(), State::Seeds { page: 0 });
            f.step(
                crate::seed_slots::on_seeds(&f, seeds::Target::Delete(0)),
                &mut Live,
            );
            f.touch(answer(dialog::Target::Accept));
            let Event::Tap { x, y } = answer(dialog::Target::Accept) else {
                unreachable!()
            };
            let t = f.now_us() + 1_000_000;
            f.step(Event::Tick { now_us: t }, &mut Live);
            f.step(Event::Press { x, y }, &mut Live);
            f.step(
                Event::Tick {
                    now_us: t + HOLD_US,
                },
                &mut Live,
            );
            assert_eq!(f.seed_count(), 0, "deleted");
            assert_eq!(trace(&f, &fingerprint), None, "the fingerprint");
            assert_eq!(trace(&f, &first), None, "a receive key");
            assert_eq!(trace(&f, &change), None, "a change key");
        }
        // The pump's keys are lent, so read once the flow is gone.
        assert!(
            m.pump.iter().all(|key| key.iter().all(|&b| b == 0)),
            "the pump's keys"
        );
        assert!(!m.pump.iter().any(|key| key[..] == pumped[..]));
    }

    /// **Nor the address or the kpub last shown**: they are public, and name
    /// the wallet.
    #[test]
    fn a_deleted_seed_leaves_no_address_or_kpub_shown_in_memory() {
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = seeded(&mut m);
        seed_tool(&mut f, 3);
        assert_eq!(f.state(), State::Address);
        let address = f.address_text().as_bytes().to_vec();
        f.step(home_button(), &mut Live);
        watch_only(&mut f, 0);
        assert_eq!(f.state(), State::KpubFormat);
        f.step(home_button(), &mut Live);
        let account = account().to_extended_public_key();
        let prefix = kassigner_kaspa::bip32_public::Prefix::Kpub;
        let (mut text, mut raw) = ([0u8; 128], [0u8; 78]);
        let n = account.to_text(prefix, &mut text).unwrap();
        account.serialize(prefix, &mut raw).unwrap();
        let shown = [
            ("the address", &address[..]),
            ("the kpub", &text[..n]),
            ("its raw form", &raw[..]),
        ];
        for (what, needle) in shown {
            assert!(trace(&f, needle).is_some(), "{what}: held while loaded");
        }
        delete_seed(&mut f);
        for (what, needle) in shown {
            assert_eq!(trace(&f, needle), None, "{what}");
        }
    }

    /// The seed in the first slot deleted on the seeds screen, from Home.
    fn delete_seed(f: &mut Flow<'_, 6>) {
        f.step(card(1), &mut Live);
        assert_eq!(f.state(), State::Seeds { page: 0 });
        f.step(
            crate::seed_slots::on_seeds(f, seeds::Target::Delete(0)),
            &mut Live,
        );
        f.touch(answer(dialog::Target::Accept));
        let (x, y) = point(answer(dialog::Target::Accept));
        let t = f.now_us() + 1_000_000;
        f.step(Event::Tick { now_us: t }, &mut Live);
        f.step(Event::Press { x, y }, &mut Live);
        f.step(
            Event::Tick {
                now_us: t + HOLD_US,
            },
            &mut Live,
        );
        assert_eq!(f.seed_count(), 0, "deleted");
    }

    /// The test seed's `44'` account node, which its wallet holds.
    fn account() -> kassigner_crypto::bip32::ExtendedPrivateKey {
        match &wallet() {
            Wallet::Hd { single, .. } => single.clone(),
            Wallet::Raw(_) => unreachable!("a seed's wallet is a tree"),
        }
    }

    /// **A deleted seed leaves no account private key in memory**: with it,
    /// every key of the account below it.
    #[test]
    fn a_deleted_seed_leaves_no_account_private_key_in_memory() {
        let needle = account().private_key().to_vec();
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = seeded(&mut m);
        assert!(trace(&f, &needle).is_some(), "held while loaded");
        delete_seed(&mut f);
        assert_eq!(trace(&f, &needle), None, "after the delete");
    }

    /// **Nor the account's chain code**: with the account's public key and the
    /// private key of a chain below it, it gives the account's private key.
    #[test]
    fn a_deleted_seed_leaves_no_account_chain_code_in_memory() {
        let needle = account().chain_code().to_vec();
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = seeded(&mut m);
        assert!(trace(&f, &needle).is_some(), "held while loaded");
        delete_seed(&mut f);
        assert_eq!(trace(&f, &needle), None, "after the delete");
    }

    /// **Nor its passphrase**, typed twice and kept in the slot.
    #[test]
    fn a_deleted_seed_leaves_no_passphrase_in_memory() {
        let needle = b"Residue9Phrase";
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = booted(&mut m, &[]);
        f.step(scan(), &mut Live);
        f.step(Event::Code(&seedqr()), &mut Live);
        f.touch(answer(dialog::Target::Accept));
        for _ in 0..2 {
            type_on(&mut f, needle);
            press(&mut f, keyboard::Key::Ok);
        }
        use_typed(&mut f);
        opened(&mut f);
        assert!(f.seed(0).expect("stored").passphrase, "with its passphrase");
        f.step(home_button(), &mut Live);
        assert!(trace(&f, needle).is_some(), "held while loaded");
        delete_seed(&mut f);
        assert_eq!(trace(&f, needle), None, "after the delete");
    }

    /// **Nor does what was typed twice, on the question that shows it**, stay
    /// anywhere in memory after the idle wipe: neither entry.
    #[test]
    fn a_wipe_leaves_nothing_of_what_was_typed_twice() {
        let needle = b"Residue9Phrase";
        for password in [false, true] {
            let mut m = Memory::new();
            let mut f: Flow<'_, 6> = booted(&mut m, &[]);
            at_use_typed(&mut f, password, needle);
            assert!(trace(&f, needle).is_some(), "held while it is asked");
            idle_wipe_takes("the question", &mut f);
            assert_eq!(trace(&f, needle), None, "{password}");
        }
    }

    /// A raw key typed, taken and opened.
    fn store_raw_key(f: &mut Flow<'_, 6>, hex: &str) {
        raw_key_keyboard(f);
        type_hex(f, hex);
        let out = f.step(hex_key(f, keyboard::Key::Ok), &mut Live);
        settled(f, out);
        read(f);
        f.touch(answer(dialog::Target::Accept));
        while matches!(f.state(), State::Opening { .. }) {
            let now_us = f.now_us();
            f.step(Event::Tick { now_us }, &mut Live);
        }
        assert_eq!(f.seed_count(), 1, "the key is stored");
    }

    /// The same for a raw key typed and stored: its bytes waited in a field of
    /// their own for the answer to its address, and were handed on the same
    /// way.
    #[test]
    fn a_wipe_leaves_none_of_a_raw_key_in_memory() {
        let w = wallet();
        let key = w.signing_key(Path::receive(5)).unwrap();
        let needle = key.private_key().to_vec();
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = booted(&mut m, &[]);
        store_raw_key(&mut f, &private_hex(&w, Path::receive(5)));
        assert!(trace(&f, &needle).is_some(), "held while stored");
        f.step(home_button(), &mut Live);
        wipe_by_logo(&mut f);
        assert_eq!(trace(&f, &needle), None, "after the wipe");
        assert_eq!(trace(&f, &needle[..8]), None, "nor a part of it");
    }

    /// The same for a seed made here by New Seed, whose words wait twice: shown
    /// for writing down, then for the passphrase.
    #[test]
    fn a_wipe_leaves_none_of_a_new_seed_s_words_in_memory() {
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = booted(&mut m, &[Source::Camera, Source::Touch]);
        assert_eq!(new_seed(&mut f, &mut Live), Some(Command::SamplesOn));
        for salt in 0..64u8 {
            let s = camera_sample(salt);
            f.step(Event::CameraSample(&s), &mut Live);
        }
        for i in 0..2000u16 {
            f.step(
                Event::TouchMoved {
                    x: i % 300,
                    y: (i * 7) % 200,
                    since_us: 40_000 + u32::from(i),
                },
                &mut Live,
            );
            if matches!(f.state(), State::ShowWords { .. }) {
                break;
            }
        }
        assert_eq!(f.state(), State::ShowWords { pos: 0 }, "a seed was made");
        let mut words = Vec::new();
        for _ in 0..12 {
            words.push(f.shown_word().expect("a word on show"));
            f.step(on_choice(0), &mut Live);
        }
        let needle = held(&words.join(" "));
        assert_eq!(f.state(), State::BackupAsk { by: Check::Words });
        f.touch(answer(dialog::Target::Accept));
        f.step(no_passphrase(), &mut Live);
        assert_eq!(f.seed_count(), 1, "the seed is stored");
        opened(&mut f);
        assert!(trace(&f, &needle).is_some(), "held while stored");
        f.step(home_button(), &mut Live);
        wipe_by_logo(&mut f);
        assert_eq!(trace(&f, &needle), None, "after the wipe");
    }

    // A seed left before it is stored. No delete and no wipe runs then: each
    // way out clears what it held.

    /// `leave` a tool holding `needle`: held before it, nowhere in the flow
    /// after it, and nothing left that the flow counts as a secret, since the
    /// idle wipe would not come for the rest.
    fn left_behind(
        how: &str,
        f: &mut Flow<'_, 6>,
        needle: &[u8],
        leave: impl FnOnce(&mut Flow<'_, 6>),
    ) {
        assert!(trace(f, needle).is_some(), "{how}: held until then");
        leave(f);
        assert_eq!(trace(f, needle), None, "{how}: left in memory");
        assert!(!f.holds_secret(), "{how}: still held");
    }

    /// Calc Last Word's twelve words made and on show, not stored: any seed
    /// being made waits in the same place.
    fn made_and_shown(f: &mut Flow<'_, 6>) -> bip39::Mnemonic {
        use kassigner_fw::ui::words::Target;
        let m = mnemonic();
        let first: Vec<u16> = (0..11).map(|i| m.index(i).unwrap()).collect();
        let mut all = first.clone();
        all.push(bip39::last_word(&first, 0).unwrap());
        word_tool(f, 6, 12);
        for i in 0..11 {
            type_word(f, m.word(i).unwrap());
        }
        f.step(on_last(Target::Ok), &mut Live);
        assert_eq!(f.state(), State::ShowWords { pos: 0 });
        bip39::from_indices(&all).unwrap()
    }

    /// A phrase's words as [`held`].
    fn held_of(m: &bip39::Mnemonic) -> Vec<u8> {
        (0..m.len())
            .flat_map(|i| m.index(i).unwrap().to_le_bytes())
            .collect()
    }

    /// **Words typed and left are nowhere in memory**: by Back or Home part
    /// way, and once the phrase is done and its seed dropped. With none
    /// counted as entered, no idle wipe would ever come for them.
    #[test]
    fn typed_words_left_are_not_in_memory() {
        for (how, exit) in [("Back", back_button()), ("Home", home_button())] {
            let mut m = Memory::new();
            let mut f: Flow<'_, 6> = booted(&mut m, &[]);
            word_tool(&mut f, 2, 12);
            for word in ["zebra", "wreck", "velvet"] {
                type_word(&mut f, word);
            }
            left_behind(how, &mut f, &held("zebra wreck velvet"), |f| {
                f.step(exit, &mut Live);
            });
        }

        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = booted(&mut m, &[]);
        let phrase = mnemonic();
        word_tool(&mut f, 2, 12);
        for i in 0..12 {
            type_word(&mut f, phrase.word(i).unwrap());
        }
        assert_eq!(f.state(), State::Passphrase { page: 0 });
        left_behind("done, then Home", &mut f, &seed_held(), |f| {
            f.step(home_button(), &mut Live);
        });
    }

    /// **Dice rolls left are nowhere in memory**: by Back or Home, and each
    /// one taken back with UNDO, which counts none as held.
    #[test]
    fn dice_rolls_left_are_not_in_memory() {
        use kassigner_fw::ui::dice::Target;
        let rolls = [1u8, 2, 3, 4, 5, 6, 6, 5, 4, 3, 2, 1];
        let digits: Vec<u8> = rolls.iter().map(|r| b'0' + r).collect();
        for (how, exit) in [
            ("Back", Some(back_button())),
            ("Home", Some(home_button())),
            ("UNDO", None),
        ] {
            let mut m = Memory::new();
            let mut f: Flow<'_, 6> = booted(&mut m, &[]);
            rolled(&mut f, 12, &rolls);
            left_behind(how, &mut f, &digits, |f| match exit {
                Some(exit) => {
                    f.step(exit, &mut Live);
                }
                None => {
                    for n in (1..=rolls.len()).rev() {
                        f.step(on_dice(Target::Undo, n), &mut Live);
                    }
                }
            });
        }
    }

    /// **A dice seed left at UNEVEN ROLLS is nowhere in memory**: by Back, by
    /// ROLL AGAIN or by Home.
    #[test]
    fn an_uneven_dice_seed_left_is_not_in_memory() {
        use kassigner_crypto::seed::{from_dice, Words};
        let rolls = rolls_with_sixes(99, 7);
        let digits: Vec<u8> = rolls.iter().map(|r| b'0' + r).collect();
        let needle = held_of(&from_dice(&digits, Words::Twelve).unwrap());
        for (how, exit) in [
            ("Back", back_button()),
            ("ROLL AGAIN", answer(dialog::Target::Cancel)),
            ("Home", home_button()),
        ] {
            let mut m = Memory::new();
            let mut f: Flow<'_, 6> = booted(&mut m, &[]);
            rolled(&mut f, 12, &rolls);
            assert_eq!(f.state(), State::DiceUneven);
            left_behind(how, &mut f, &needle, |f| {
                f.touch(exit);
            });
        }
    }

    /// **A seed made and left before it is stored is nowhere in memory**: by
    /// Back or Home from its words, and by Home from BACKUP CHECK and from
    /// the check itself.
    #[test]
    fn a_made_seed_left_is_not_in_memory() {
        for (how, exit) in [("Back", back_button()), ("Home", home_button())] {
            let mut m = Memory::new();
            let mut f: Flow<'_, 6> = booted(&mut m, &[]);
            let seed = made_and_shown(&mut f);
            left_behind(how, &mut f, &held_of(&seed), |f| {
                f.touch(exit);
            });
        }
        for checking in [false, true] {
            let mut m = Memory::new();
            let mut f: Flow<'_, 6> = booted(&mut m, &[]);
            let seed = made_and_shown(&mut f);
            words_through(&mut f, &seed);
            if checking {
                f.touch(answer(dialog::Target::Cancel));
                assert_eq!(f.state(), State::WordCheck { round: 0 });
            }
            let how = format!("Home, checking {checking}");
            left_behind(&how, &mut f, &held_of(&seed), |f| {
                f.touch(home_button());
            });
        }
    }

    /// **The answers of a backup check are cleared where they stood**, with
    /// the check left by Home, by Back, by a wrong word or passed: the words
    /// offered, the places asked and which was right. The last two are a few
    /// small numbers, found anywhere, so the place they were in is read, not
    /// the whole flow.
    #[test]
    fn a_backup_checks_answers_are_cleared() {
        /// Picks at the last round.
        enum Leave {
            Tap(Event<'static>),
            Wrong,
            Right,
        }
        for (how, leave) in [
            ("Home", Leave::Tap(home_button())),
            ("Back", Leave::Tap(back_button())),
            ("a wrong word", Leave::Wrong),
            ("passed", Leave::Right),
        ] {
            let mut m = Memory::new();
            let mut f: Flow<'_, 6> = booted(&mut m, &[]);
            let seed = made_and_shown(&mut f);
            words_through(&mut f, &seed);
            f.touch(answer(dialog::Target::Cancel));
            let (mut offered, mut places, mut rights) = (Vec::new(), Vec::new(), Vec::new());
            for round in 0..CHECK_ROUNDS {
                assert_eq!(f.state(), State::WordCheck { round });
                let (place, words) = f.check_words().expect("words offered");
                let right = seed.word(usize::from(place)).unwrap();
                let k = words.iter().position(|w| *w == right).unwrap();
                offered.extend(held(&words.join(" ")));
                places.push(place);
                rights.push(k as u8);
                if round + 1 < CHECK_ROUNDS {
                    f.touch(on_choice(k));
                }
            }
            // The places and the right ones stand side by side, in the order
            // the compiler gave them. Each must be found exactly once: a
            // chance match elsewhere would have the wrong place read below.
            let stood = [
                vec![offered],
                vec![
                    [places.clone(), rights.clone()].concat(),
                    [rights.clone(), places].concat(),
                ],
            ]
            .map(|needles| {
                let len = needles[0].len();
                let at: Vec<usize> = bytes_of(&f)
                    .windows(len)
                    .enumerate()
                    .filter(|(_, w)| needles.iter().any(|n| n == w))
                    .map(|(at, _)| at)
                    .collect();
                assert_eq!(at.len(), 1, "{how}: held exactly once, found at {at:?}");
                at[0]..at[0] + len
            });
            let k = usize::from(rights[rights.len() - 1]);
            f.touch(match leave {
                Leave::Tap(exit) => exit,
                Leave::Wrong => on_choice((k + 1) % 4),
                Leave::Right => on_choice(k),
            });
            assert!(!matches!(f.state(), State::WordCheck { .. }), "{how}: left");
            for place in stood {
                assert!(
                    bytes_of(&f)[place].iter().all(|&b| b == 0),
                    "{how}: an answer left in memory"
                );
            }
        }
    }

    /// **A seed scanned and not loaded is nowhere in memory**: LOAD SEED?
    /// answered with Cancel, Back or Home.
    #[test]
    fn a_scanned_seed_not_loaded_is_not_in_memory() {
        for (how, exit) in [
            ("Cancel", answer(dialog::Target::Cancel)),
            ("Back", back_button()),
            ("Home", home_button()),
        ] {
            let mut m = Memory::new();
            let mut f: Flow<'_, 6> = booted(&mut m, &[]);
            f.step(scan(), &mut Live);
            f.step(Event::Code(&seedqr()), &mut Live);
            assert_eq!(f.state(), State::Loading);
            left_behind(how, &mut f, &seed_held(), |f| {
                f.touch(exit);
            });
        }
    }

    /// **A capture left part way holds nothing**: what New Seed had gathered
    /// goes with Back.
    #[test]
    fn a_capture_left_holds_nothing() {
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = booted(&mut m, &[Source::Camera, Source::Touch]);
        new_seed(&mut f, &mut Live);
        f.step(Event::CameraSample(&camera_sample(1)), &mut Live);
        assert!(f.holds_secret(), "held while gathering");
        let back = tap_in(kassigner_fw::ui::camera::back(SCALE));
        let out = f.step(back, &mut Live);
        assert_eq!(out.command, Some(Command::SamplesOff));
        assert!(!f.holds_secret(), "let go");
    }

    /// **A deleted seed leaves none of the keys a search found**, past the
    /// first addresses: neither the one that signed nor the others the search
    /// derived beside it.
    #[test]
    fn a_deleted_seed_leaves_no_searched_key_in_memory() {
        let w = wallet();
        let key = |i| {
            let path = Path::receive(kassigner_fw::limits::RECEIVE_DEPTH + i);
            w.signing_key(path).unwrap().x_only()
        };
        let (found, beside) = (key(30), key(31));
        let mut m = Memory::new();
        let mut f: Flow<'_, 6> = seeded(&mut m);
        let req = request(5 * KAS, &p2pk(&found), &[(4 * KAS, &p2pk(&[7; 32]))]);
        f.step(scan(), &mut Live);
        deliver(&mut f, &req);
        swept(&mut f);
        assert_eq!(f.state(), State::Reviewing, "the search found the key");
        f.touch(home_button());
        first_tick(&mut f);
        let now_us = f.now_us() + REFUSED_US;
        f.step(Event::Tick { now_us }, &mut Live);
        assert_eq!(f.state(), State::Home, "declined");
        assert!(trace(&f, &found).is_some(), "held while loaded");
        assert!(trace(&f, &beside).is_some(), "held while loaded");
        delete_seed(&mut f);
        assert_eq!(trace(&f, &found), None, "the key found");
        assert_eq!(trace(&f, &beside), None, "a key searched beside it");
    }
}
