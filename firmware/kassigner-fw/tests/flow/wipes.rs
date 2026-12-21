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
            f.step(answer(dialog::Target::Accept), &mut Live);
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
}
