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

//! The fuse verdict, on the host, for every board at once.
//!
//! Fixtures: the two provisioned units as their fuses were read, a blank
//! chip, and one built to pass; each case moves one fuse from one of them.
//! The M5's were read by its own firmware, as its Secure Download refuses
//! `espefuse`. A state not read (the Waveshare's key data locks) takes the
//! worse value, so no pass rests on a guess in the unit's favour.

use std::cell::Cell;

use kassigner_hal::provisioning::{
    Holes, KeyBlock, Line, Provisioning, Reading, Slot, Verdict, Weight, DIGEST_SLOTS,
    FILLABLE_BELOW, KEY_BLOCKS, LINES, LOOKS, PURPOSE_DIGEST,
};

/// The bits a digest has set, on average: half of its 256.
const DIGEST_BITS: u32 = 128;

/// Three different keys' digests, each with [`DIGEST_BITS`] set, so nothing
/// but the whole digest tells them apart.
const OWNER: [u32; 8] = [0x5555_5555; 8];
const STRANGER: [u32; 8] = [0x3333_3333; 8];
const THIRD: [u32; 8] = [0x0F0F_0F0F; 8];

/// A key block holding the owner's digest for slot `k`, written, both locks
/// burned.
fn digest(k: u8) -> KeyBlock {
    KeyBlock {
        purpose: PURPOSE_DIGEST + k,
        purpose_locked: true,
        bits: DIGEST_BITS,
        locked: true,
        data: OWNER,
    }
}

/// A key block never used, its purpose locked at "user", its data open.
fn spare() -> KeyBlock {
    KeyBlock {
        purpose: 0,
        purpose_locked: true,
        bits: 0,
        locked: false,
        data: [0; 8],
    }
}

/// A chip as it leaves the factory.
fn blank() -> Reading {
    Reading {
        usb_serial_off: Some(false),
        ..Reading::default()
    }
}

/// The provisioned Waveshare as `espefuse summary` read it: its key's digest
/// in key blocks 0 and 1, every key purpose write-protected, download mode
/// open. Its key data locks were not noted, so they are taken as open, the
/// worse case.
fn waveshare() -> Reading {
    let mut keys = [spare(); KEY_BLOCKS];
    keys[0] = KeyBlock {
        locked: false,
        ..digest(0)
    };
    keys[1] = KeyBlock {
        locked: false,
        ..digest(1)
    };
    Reading {
        secure_boot: true,
        pad_jtag_off: true,
        usb_jtag_off: true,
        revoked: [false, false, true],
        keys,
        usb_serial_off: Some(false),
        ..Reading::default()
    }
}

/// A key block never touched: purpose "user" and not write-protected, data
/// empty and open.
fn untouched() -> KeyBlock {
    KeyBlock {
        purpose: 0,
        purpose_locked: false,
        bits: 0,
        locked: false,
        data: [0; 8],
    }
}

/// The provisioned M5 as its own firmware read it (the v1.1.0 release build
/// signed with its owner's key): its key's digest in key block 0, both locks
/// burned; key blocks 1 to 5 untouched, purposes never write-protected;
/// Secure Download on.
fn m5() -> Reading {
    let mut keys = [untouched(); KEY_BLOCKS];
    keys[0] = digest(0);
    Reading {
        secure_boot: true,
        pad_jtag_off: true,
        usb_jtag_off: true,
        secure_download: true,
        revoked: [false, true, true],
        keys,
        usb_serial_off: Some(false),
        ..Reading::default()
    }
}

/// Everything judged as it should be, nothing recommended burned.
fn provisioned() -> Reading {
    Reading {
        secure_download: true,
        ..waveshare()
    }
}

/// No holes open.
const NONE: Holes = Holes {
    key_slot: false,
    jtag: false,
    download: false,
};

/// Only download mode open.
const DOWNLOAD: Holes = Holes {
    download: true,
    ..NONE
};

#[test]
fn a_blank_chip_is_blank() {
    assert_eq!(blank().verdict(), Verdict::Blank);
    assert_eq!(blank().verdict().line(), "eFuse: Secure Boot off");
    assert!(!blank().verdict().is_provisioned());
    assert!(!blank().verdict().is_closed());
}

/// **Blank is blank whatever else is burned**: with Secure Boot off any
/// image runs, so no other fuse is judged.
#[test]
fn without_secure_boot_nothing_else_counts() {
    let r = Reading {
        secure_boot: false,
        ..provisioned()
    };
    assert_eq!(r.verdict(), Verdict::Blank);
    let r = Reading {
        secure_boot: false,
        ..waveshare()
    };
    assert_eq!(r.verdict(), Verdict::Blank);
}

/// **The Waveshare, as read, has download mode open and nothing else.**
/// Burned to Secure Download it is provisioned.
#[test]
fn the_waveshare_as_read_has_only_download_open() {
    let w = waveshare();
    assert_eq!(w.verdict(), Verdict::Holes(DOWNLOAD));
    assert_eq!(w.verdict().line(), "Open: download");
    assert!(w.verdict().is_provisioned());
    assert!(!w.verdict().is_closed());
    assert!(!w.digest_slot_open());
    assert_eq!(provisioned().verdict(), Verdict::Provisioned);
    assert_eq!(provisioned().verdict().line(), "eFuse: provisioned");
}

/// **The M5 as read is provisioned.** Its key blocks 1 to 5 could be
/// pointed at slot 0 and filled, but key block 0 comes first with its
/// purpose locked on the slot, and the ROM checks only the first.
#[test]
fn the_m5_as_read_is_provisioned() {
    let m = m5();
    assert_eq!(m.slot(0), Slot::Held(0));
    assert_eq!(m.slot(1), Slot::Revoked);
    assert_eq!(m.slot(2), Slot::Revoked);
    assert!(!m.digest_slot_open());
    assert_eq!(m.verdict(), Verdict::Provisioned);
    assert!(m.verdict().is_closed());
    assert_eq!(m.verdict().line(), "eFuse: provisioned");
    // What its console printed, line for line.
    assert_eq!(m.slot(0).to_string(), "held by KEY0");
    assert_eq!(
        m.keys[0].to_string(),
        "purpose  9 (digest 0), purpose locked, data written, data locked"
    );
    assert_eq!(
        m.keys[1].to_string(),
        "purpose  0 (user), purpose open, data empty, data open"
    );
    let lines: Vec<String> = m.lines().iter().map(|l| l.to_string()).collect();
    assert_eq!(lines[3], "digest slots       closed   required");
    assert_eq!(lines[4], "download mode      secure   required");
}

/// **Each hole, alone, is named alone.**
#[test]
fn each_hole_alone_is_named() {
    type Case = (fn(&mut Reading), Holes, &'static str);
    let jtag = Holes { jtag: true, ..NONE };
    let slot = Holes {
        key_slot: true,
        ..NONE
    };
    let cases: [Case; 5] = [
        (|r| r.pad_jtag_off = false, jtag, "Open: JTAG"),
        (|r| r.usb_jtag_off = false, jtag, "Open: JTAG"),
        // Slot 1's block emptied, its data unlocked as in the fixture.
        (|r| r.keys[1].bits = 0, slot, "Open: key slot"),
        // Slot 0's holder with its purpose unlocked, and a later empty spare
        // whose purpose can still be set.
        (
            |r| {
                r.keys[0].purpose_locked = false;
                r.keys[5].purpose_locked = false;
            },
            slot,
            "Open: key slot",
        ),
        (|r| r.secure_download = false, DOWNLOAD, "Open: download"),
    ];
    for (i, (break_it, holes, line)) in cases.into_iter().enumerate() {
        let mut r = provisioned();
        break_it(&mut r);
        assert_eq!(r.verdict(), Verdict::Holes(holes), "case {i}");
        assert_eq!(r.verdict().line(), line, "case {i}");
    }
}

/// **Every open hole is named, not only the first**, worst first.
#[test]
fn every_open_hole_is_named() {
    let mut r = provisioned();
    r.secure_download = false;
    r.keys[0].purpose_locked = false;
    r.keys[3].purpose_locked = false;
    let both = Holes {
        key_slot: true,
        download: true,
        ..NONE
    };
    assert_eq!(r.verdict(), Verdict::Holes(both));
    assert_eq!(r.verdict().line(), "Open: key slot, download");
    r.usb_jtag_off = false;
    let all = Holes {
        key_slot: true,
        jtag: true,
        download: true,
    };
    assert_eq!(r.verdict(), Verdict::Holes(all));
    assert_eq!(r.verdict().line(), "Open: key slot, JTAG, download");
    r.secure_boot = false;
    assert_eq!(r.verdict(), Verdict::Blank);
}

/// The holes are read the same whether Secure Boot is on or not; only the
/// verdict sets them aside on a blank chip.
#[test]
fn the_holes_do_not_depend_on_secure_boot() {
    let all = Holes {
        key_slot: true,
        jtag: true,
        download: true,
    };
    assert_eq!(blank().holes(), all);
    assert_eq!(provisioned().holes(), NONE);
    assert_eq!(waveshare().holes(), DOWNLOAD);
}

/// Download mode is closed by Secure Download, by download disabled, or by
/// both; by neither it is open.
#[test]
fn download_closes_either_way() {
    for (off, secure, closed) in [
        (false, false, false),
        (true, false, true),
        (false, true, true),
        (true, true, true),
    ] {
        let r = Reading {
            download_off: off,
            secure_download: secure,
            ..provisioned()
        };
        assert_eq!(r.download_closed(), closed, "off {off}, secure {secure}");
        assert_eq!(r.verdict().is_closed(), closed);
    }
}

/// **No recommended or shown fuse moves the verdict**, either way, on a
/// passing unit or a failing one.
#[test]
fn recommended_and_shown_fuses_do_not_judge() {
    let flips: [fn(&mut Reading); 7] = [
        |r| r.direct_boot_off = !r.direct_boot_off,
        |r| r.soft_jtag_off = !r.soft_jtag_off,
        |r| r.aggressive_revoke = !r.aggressive_revoke,
        |r| r.read_protect_locked = !r.read_protect_locked,
        |r| r.force_download_off = !r.force_download_off,
        |r| r.usb_serial_off = Some(true),
        |r| r.usb_serial_off = None,
    ];
    for base in [provisioned(), waveshare(), m5(), blank()] {
        for (i, flip) in flips.iter().enumerate() {
            let mut r = base;
            flip(&mut r);
            assert_eq!(r.verdict(), base.verdict(), "flip {i}");
        }
    }
}

// ── The digest slots ────────────────────────────────────────────────────────

/// A revoked slot is closed whatever could be aimed at it.
#[test]
fn a_revoked_slot_is_closed() {
    let mut r = blank();
    r.revoked = [true; DIGEST_SLOTS];
    for k in 0..DIGEST_SLOTS {
        assert_eq!(r.slot(k), Slot::Revoked);
    }
    assert!(!r.digest_slot_open());
}

/// A blank chip's slots are all open, through its first key block: every
/// purpose is writable and every block empty.
#[test]
fn a_blank_chips_slots_are_open() {
    for k in 0..DIGEST_SLOTS {
        assert_eq!(blank().slot(k), Slot::Open(0));
    }
}

/// **A slot is held only by a block that holds a digest or is locked**: one
/// naming the slot with empty, unlocked data can take someone else's digest.
#[test]
fn a_named_but_empty_block_is_a_door() {
    let mut r = provisioned();
    assert_eq!(r.slot(1), Slot::Held(1));

    r.keys[1].bits = 0;
    r.keys[1].locked = true;
    assert_eq!(
        r.slot(1),
        Slot::Held(1),
        "empty but locked: nothing goes in"
    );

    r.keys[1].locked = false;
    assert_eq!(r.slot(1), Slot::Open(1));
    assert!(r.digest_slot_open());
}

/// **A first holder with its purpose locked closes its slot for good**: a
/// later spare pointed at the slot and filled would never be read, as the
/// ROM checks only the first block naming the slot.
#[test]
fn a_locked_holder_met_first_closes_its_slot() {
    let mut r = provisioned();
    r.keys[4].purpose_locked = false;
    assert_eq!(r.slot(0), Slot::Held(0));
    assert_eq!(r.slot(1), Slot::Held(1));
    assert_eq!(r.slot(2), Slot::Revoked);
    assert!(!r.digest_slot_open());
}

/// **A holder with its purpose unlocked closes nothing**: its purpose can
/// move on, and a later spare, pointed at the slot and filled, becomes the
/// first.
#[test]
fn a_movable_holder_closes_nothing() {
    let mut r = provisioned();
    r.keys[0].purpose_locked = false;
    assert_eq!(r.slot(0), Slot::Held(0), "nothing after it to fill");
    r.keys[4].purpose_locked = false;
    assert_eq!(r.slot(0), Slot::Open(4));
    assert_eq!(r.slot(1), Slot::Held(1), "slot 1's holder is still locked");
    assert_eq!(
        r.verdict(),
        Verdict::Holes(Holes {
            key_slot: true,
            jtag: false,
            download: false,
        })
    );
}

/// **A door before a locked holder counts**: met first, it is the one the
/// ROM would check.
#[test]
fn a_door_before_a_locked_holder_counts() {
    let mut r = provisioned();
    r.keys[0] = untouched();
    r.keys[2] = digest(0);
    assert_eq!(r.slot(0), Slot::Open(0));
    r.keys[0].purpose_locked = true;
    assert_eq!(r.slot(0), Slot::Held(2), "a locked spare reaches nothing");
}

/// **Stray bits are no lock.** A block naming the slot with a few bits set
/// and its data unlocked still takes a digest that covers them, found by
/// trying keys. From [`FILLABLE_BELOW`] bits on, the data is a digest nobody
/// can make their own, locked or not, as a real digest is.
#[test]
fn stray_bits_in_an_unlocked_block_are_a_door() {
    let mut r = provisioned();
    r.keys[1].bits = 3;
    assert_eq!(r.slot(1), Slot::Open(1));
    assert_eq!(r.verdict().line(), "Open: key slot");
    r.keys[1].bits = FILLABLE_BELOW - 1;
    assert_eq!(r.slot(1), Slot::Open(1));
    r.keys[1].bits = FILLABLE_BELOW;
    assert_eq!(r.slot(1), Slot::Held(1));
    r.keys[1].bits = 3;
    r.keys[1].locked = true;
    assert_eq!(r.slot(1), Slot::Held(1), "locked: nothing more goes in");
    assert_eq!(r.verdict(), Verdict::Provisioned);
    // The console says written for any bit set, whatever the threshold.
    assert_eq!(
        r.keys[1].to_string(),
        "purpose 10 (digest 1), purpose locked, data written, data locked"
    );
}

/// **A written block that can still be pointed at a slot is a door**: its
/// digest may be someone else's, burned before the unit was locked, and one
/// more burn has the ROM check it. The data's lock changes nothing.
#[test]
fn a_writable_purpose_over_written_data_is_a_door() {
    for locked in [true, false] {
        let waiting = KeyBlock {
            purpose: 0,
            purpose_locked: false,
            bits: DIGEST_BITS,
            locked,
            data: STRANGER,
        };
        // Before the owner's block, it takes the owner's slot.
        let mut r = m5();
        r.keys = [spare(); KEY_BLOCKS];
        r.keys[0] = waiting;
        r.keys[1] = digest(0);
        assert_eq!(r.slot(0), Slot::Open(0));
        assert_eq!(r.verdict().line(), "Open: key slot");
        // After it, that slot is held for good and the others are revoked.
        r.keys.swap(0, 1);
        assert_eq!(r.slot(0), Slot::Held(0));
        assert_eq!(r.verdict(), Verdict::Provisioned);
        // Or it takes a slot nothing holds, once that is not revoked.
        r.revoked[2] = false;
        assert_eq!(r.slot(2), Slot::Open(1));
        // With its purpose locked it reaches nothing.
        r.keys[1].purpose_locked = true;
        assert_eq!(r.slot(2), Slot::Unused);
        assert_eq!(r.verdict(), Verdict::Provisioned);
    }
}

/// **The first block naming a slot is the one that holds it**, as the ROM
/// checks no other, whether or not a later one has its purpose locked.
#[test]
fn the_first_block_naming_a_slot_holds_it() {
    let mut r = m5();
    r.keys = [spare(); KEY_BLOCKS];
    r.keys[0] = digest(0);
    r.keys[0].purpose_locked = false;
    r.keys[1] = digest(0);
    assert_eq!(r.slot(0), Slot::Held(0));
    assert_eq!(r.slot(0).to_string(), "held by KEY0");
    assert_eq!(r.verdict(), Verdict::Provisioned);
}

/// **A second key waiting behind a movable first one is a door**: both name
/// the slot, and one burn moves the first's purpose on and has the ROM check
/// the second. The same key there changes nothing; one that cannot be read,
/// on either side, is not known to be the same.
#[test]
fn another_key_behind_a_movable_holder_is_a_door() {
    let unread = KeyBlock {
        bits: 0,
        data: [0; 8],
        ..digest(0)
    };
    let stranger = KeyBlock {
        data: STRANGER,
        ..digest(0)
    };
    for (first, second, door) in [
        (digest(0), digest(0), false),
        (digest(0), stranger, true),
        (digest(0), unread, true),
        (unread, digest(0), true),
        (unread, unread, true),
    ] {
        for second_locked in [true, false] {
            let mut r = m5();
            r.keys = [spare(); KEY_BLOCKS];
            r.keys[0] = KeyBlock {
                purpose_locked: false,
                ..first
            };
            r.keys[2] = KeyBlock {
                purpose_locked: second_locked,
                ..second
            };
            if door {
                assert_eq!(r.slot(0), Slot::Open(2));
                assert_eq!(r.verdict().line(), "Open: key slot");
            } else {
                assert_eq!(r.slot(0), Slot::Held(0));
                assert_eq!(r.verdict(), Verdict::Provisioned);
            }
            // With the first's purpose locked, the second is never checked.
            r.keys[0].purpose_locked = true;
            assert_eq!(r.slot(0), Slot::Held(0));
            assert_eq!(r.verdict(), Verdict::Provisioned);
        }
    }
    // Past one with the same key, still movable, the next counts too; past
    // a locked one, nothing does.
    let mut r = m5();
    r.keys = [spare(); KEY_BLOCKS];
    r.keys[0] = digest(0);
    r.keys[1] = digest(0);
    r.keys[2] = stranger;
    r.keys[0].purpose_locked = false;
    assert_eq!(r.slot(0), Slot::Held(0));
    r.keys[1].purpose_locked = false;
    assert_eq!(r.slot(0), Slot::Open(2));
}

// ── The keys trusted ────────────────────────────────────────────────────────

/// A unit closed in everything, slot `k` held by key block `k` with this
/// digest, or revoked.
fn trusting(slots: [Option<[u32; 8]>; DIGEST_SLOTS]) -> Reading {
    let mut r = Reading {
        revoked: slots.map(|s| s.is_none()),
        ..provisioned()
    };
    r.keys = [spare(); KEY_BLOCKS];
    for (k, slot) in slots.into_iter().enumerate() {
        if let Some(data) = slot {
            r.keys[k] = KeyBlock {
                bits: data.iter().map(|w| w.count_ones()).sum(),
                data,
                ..digest(k as u8)
            };
        }
    }
    r
}

/// **A unit that trusts more than one key says how many.** The same key in
/// two or three slots is one key, as on the provisioned Waveshare.
#[test]
fn different_keys_are_counted_and_the_same_one_is_not() {
    let (own, other, third) = (Some(OWNER), Some(STRANGER), Some(THIRD));
    // One bit moved in one word, whichever: the same count, another key.
    let bits = |d: [u32; 8]| d.iter().map(|w| w.count_ones()).sum::<u32>();
    assert_eq!([OWNER, STRANGER, THIRD].map(bits), [DIGEST_BITS; 3]);
    for word in 0..8 {
        let mut near = OWNER;
        near[word] = 0x5555_5556;
        assert_eq!(bits(near), DIGEST_BITS);
        let r = trusting([own, Some(near), None]);
        assert_eq!(r.verdict(), Verdict::Keys(2), "word {word}");
    }

    for (slots, verdict, line) in [
        // As the guide leaves a unit.
        (
            [own, None, None],
            Verdict::Provisioned,
            "eFuse: provisioned",
        ),
        ([own, own, None], Verdict::Provisioned, "eFuse: provisioned"),
        ([own, own, own], Verdict::Provisioned, "eFuse: provisioned"),
        (
            [own, other, None],
            Verdict::Keys(2),
            "eFuse: 2 keys trusted",
        ),
        (
            [None, own, other],
            Verdict::Keys(2),
            "eFuse: 2 keys trusted",
        ),
        ([own, own, other], Verdict::Keys(2), "eFuse: 2 keys trusted"),
        ([own, other, own], Verdict::Keys(2), "eFuse: 2 keys trusted"),
        ([other, own, own], Verdict::Keys(2), "eFuse: 2 keys trusted"),
        (
            [own, other, third],
            Verdict::Keys(3),
            "eFuse: 3 keys trusted",
        ),
    ] {
        let r = trusting(slots);
        assert_eq!(r.verdict(), verdict, "{slots:x?}");
        assert_eq!(r.verdict().line(), line, "{slots:x?}");
        assert!(r.verdict().is_provisioned() && r.verdict().is_closed());
        assert!(!r.holes().any());
    }
}

/// **A key no slot trusts does not count**: one in a revoked slot, one that
/// names no slot, one after the block the ROM checks.
#[test]
fn a_key_nothing_trusts_does_not_count() {
    let mut r = trusting([Some(OWNER), Some(STRANGER), Some(THIRD)]);
    r.revoked = [false, true, true];
    assert_eq!(r.verdict(), Verdict::Provisioned);
    r.revoked = [false, false, true];
    assert_eq!(r.verdict(), Verdict::Keys(2));

    let mut r = trusting([Some(OWNER), None, None]);
    r.keys[3] = KeyBlock {
        purpose: 0,
        data: STRANGER,
        ..digest(0)
    };
    r.keys[4] = KeyBlock {
        data: STRANGER,
        ..digest(0)
    };
    assert_eq!(r.verdict(), Verdict::Provisioned);
}

/// **A digest that cannot be read is nobody's known key**: a read-protected
/// block reads as zeros, so it is never taken for the key of another slot,
/// not even of another that cannot be read. Alone, it is one key.
#[test]
fn a_digest_that_cannot_be_read_counts_as_another_key() {
    let (own, hidden) = (Some(OWNER), Some([0; 8]));
    for (slots, verdict) in [
        ([own, hidden, None], Verdict::Keys(2)),
        ([hidden, own, None], Verdict::Keys(2)),
        ([hidden, hidden, None], Verdict::Keys(2)),
        ([own, own, hidden], Verdict::Keys(2)),
        ([own, hidden, hidden], Verdict::Keys(3)),
        ([hidden, None, None], Verdict::Provisioned),
    ] {
        assert_eq!(trusting(slots).verdict(), verdict, "{slots:x?}");
    }
}

/// A hole, or Secure Boot off, is said before any count of keys.
#[test]
fn holes_and_blank_come_before_the_keys() {
    let mut r = trusting([Some(OWNER), Some(STRANGER), None]);
    r.secure_download = false;
    assert_eq!(r.verdict(), Verdict::Holes(DOWNLOAD));
    r.secure_boot = false;
    assert_eq!(r.verdict(), Verdict::Blank);
}

/// **A purpose only gains bits.** From 2 a block reaches digest 1 and 2 (10
/// and 11), never digest 0 (9); from 8 it reaches all three; from 4 none.
#[test]
fn a_purpose_reaches_only_its_supersets() {
    let open_slots = |purpose: u8| -> [bool; DIGEST_SLOTS] {
        let mut r = blank();
        r.keys = [spare(); KEY_BLOCKS];
        r.keys[2] = KeyBlock {
            purpose,
            purpose_locked: false,
            bits: 0,
            locked: false,
            data: [0; 8],
        };
        [0, 1, 2].map(|k| r.slot(k) == Slot::Open(2))
    };
    assert_eq!(open_slots(0), [true, true, true]);
    assert_eq!(open_slots(1), [true, false, true]);
    assert_eq!(open_slots(2), [false, true, true]);
    assert_eq!(open_slots(3), [false, false, true]);
    assert_eq!(open_slots(4), [false, false, false]);
    assert_eq!(open_slots(8), [true, true, true]);
    assert_eq!(open_slots(9), [true, false, true]);
    assert_eq!(open_slots(12), [false, false, false]);
}

/// A locked purpose reaches only the slot it already names.
#[test]
fn a_locked_purpose_reaches_only_its_own_slot() {
    let mut r = blank();
    r.keys = [spare(); KEY_BLOCKS];
    r.keys[3] = KeyBlock {
        purpose: PURPOSE_DIGEST + 2,
        purpose_locked: true,
        bits: 0,
        locked: false,
        data: [0; 8],
    };
    assert_eq!(r.slot(0), Slot::Unused);
    assert_eq!(r.slot(1), Slot::Unused);
    assert_eq!(r.slot(2), Slot::Open(3));
}

/// On v3 a purpose has five bits: with the fifth burned it names no digest
/// slot, locked or not, as bits only go from 0 to 1. 25 is not slot 0's 9.
#[test]
fn a_fifth_purpose_bit_names_no_slot() {
    for purpose_locked in [true, false] {
        let mut r = blank();
        r.keys = [spare(); KEY_BLOCKS];
        r.keys[1] = KeyBlock {
            purpose: PURPOSE_DIGEST + 16,
            purpose_locked,
            bits: 0,
            locked: false,
            data: [0; 8],
        };
        for k in 0..DIGEST_SLOTS {
            assert_eq!(r.slot(k), Slot::Unused);
        }
    }
}

/// A digest is found in whichever block it sits.
#[test]
fn a_digest_is_found_wherever_it_sits() {
    let mut r = provisioned();
    r.revoked = [false; DIGEST_SLOTS];
    r.keys = [spare(), spare(), spare(), digest(2), digest(0), digest(1)];
    assert_eq!(r.slot(0), Slot::Held(4));
    assert_eq!(r.slot(1), Slot::Held(5));
    assert_eq!(r.slot(2), Slot::Held(3));
    assert_eq!(r.verdict(), Verdict::Provisioned);
}

/// A slot past the last reads as revoked, not as a panic.
#[test]
fn a_slot_past_the_last_is_revoked() {
    assert_eq!(blank().slot(DIGEST_SLOTS), Slot::Revoked);
}

// ── What the console shows ──────────────────────────────────────────────────

/// **Every verdict's line is distinct and fits the screen's 30
/// characters**: all eight hole sets, blank, provisioned, and two and three
/// keys.
#[test]
fn every_verdict_line_fits() {
    let mut lines = vec![
        Verdict::Blank.line(),
        Verdict::Provisioned.line(),
        Verdict::Keys(2).line(),
        Verdict::Keys(3).line(),
        Verdict::Misread.line(),
    ];
    for bits in 1u8..8 {
        let holes = Holes {
            key_slot: bits & 1 != 0,
            jtag: bits & 2 != 0,
            download: bits & 4 != 0,
        };
        assert!(holes.any());
        let line = Verdict::Holes(holes).line();
        assert!(line.starts_with("Open: "), "{line:?}");
        assert_eq!(line.contains("key slot"), holes.key_slot, "{line:?}");
        assert_eq!(line.contains("JTAG"), holes.jtag, "{line:?}");
        assert_eq!(line.contains("download"), holes.download, "{line:?}");
        lines.push(line);
    }
    assert!(!NONE.any());
    assert_eq!(NONE.line(), "");
    for line in &lines {
        assert!(line.len() <= 30, "{line:?} is {} characters", line.len());
    }
    let mut unique = lines.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), lines.len(), "every line distinct");
}

/// **The judged lines agree with the verdict**: on every fixture Secure
/// Boot's line holds exactly when the unit is not blank, and with Secure
/// Boot on the other required lines that fail are exactly its holes.
#[test]
fn the_lines_agree_with_the_verdict() {
    let mut jtag = provisioned();
    jtag.pad_jtag_off = false;
    let keys = trusting([Some(OWNER), Some(STRANGER), None]);
    for r in [blank(), waveshare(), m5(), provisioned(), jtag, keys] {
        let lines = r.lines();
        assert_eq!(lines.len(), LINES);
        let required: Vec<&Line> = lines
            .iter()
            .filter(|l| l.weight == Weight::Required)
            .collect();
        assert_eq!(required.len(), 5, "Secure Boot, two JTAG, slots, download");
        assert!(lines[..5].iter().all(|l| l.weight == Weight::Required));
        let missing = |what: &str| required.iter().any(|l| l.what == what && !l.holds);
        assert_eq!(missing("secure boot"), r.verdict() == Verdict::Blank);
        let holes = Holes {
            key_slot: missing("digest slots"),
            jtag: missing("JTAG by pad") || missing("JTAG by USB"),
            download: missing("download mode"),
        };
        match r.verdict() {
            Verdict::Blank => {}
            Verdict::Provisioned | Verdict::Keys(_) => assert!(!holes.any()),
            Verdict::Holes(open) => assert_eq!(open, holes),
            Verdict::Misread => panic!("no fixture is"),
        }
    }
}

/// What the console prints, character for character, for the Waveshare.
#[test]
fn the_waveshare_report_reads_as_expected() {
    let w = waveshare();
    let lines: Vec<String> = w.lines().iter().map(|l| l.to_string()).collect();
    assert_eq!(lines[0], "secure boot        on       required");
    assert_eq!(lines[4], "download mode      OPEN     required, MISSING");
    assert_eq!(
        lines[5],
        "direct boot        on       recommended, not burned"
    );
    assert_eq!(lines[10].trim_end(), "USB serial         on");
    assert_eq!(w.slot(0).to_string(), "held by KEY0");
    assert_eq!(w.slot(2).to_string(), "revoked");
    assert_eq!(
        w.keys[0].to_string(),
        "purpose  9 (digest 0), purpose locked, data written, data open"
    );
    assert_eq!(
        w.keys[2].to_string(),
        "purpose  0 (user), purpose locked, data empty, data open"
    );
    let mut r = provisioned();
    r.keys[0].purpose_locked = false;
    r.keys[4].purpose_locked = false;
    assert_eq!(r.slot(0).to_string(), "OPEN through KEY4");
}

/// The P4 has no USB Serial/JTAG disable fuse, and says so.
#[test]
fn a_fuse_the_chip_lacks_reads_not_applicable() {
    let r = Reading {
        usb_serial_off: None,
        ..provisioned()
    };
    assert_eq!(r.lines()[10].state, "n/a");
}

// ── The trait ───────────────────────────────────────────────────────────────

/// A reader whose looks are given one by one, the last again and again.
struct Bench {
    looks: Vec<Reading>,
    taken: Cell<usize>,
}

impl Bench {
    fn new(looks: &[Reading]) -> Self {
        let (looks, taken) = (looks.to_vec(), Cell::new(0));
        Self { looks, taken }
    }
}

impl Provisioning for Bench {
    fn look(&self) -> Reading {
        let n = self.taken.replace(self.taken.get() + 1);
        self.looks[n.min(self.looks.len() - 1)]
    }
}

/// A board reads and this crate judges: a board's reader gets
/// [`Provisioning::verdict`] without writing one. Two readings are enough
/// when they agree.
#[test]
fn a_reader_gets_the_verdict_for_free() {
    for r in [blank(), waveshare(), m5(), provisioned()] {
        let bench = Bench::new(&[r]);
        assert_eq!(bench.verdict(), r.verdict());
        assert_eq!(bench.taken.get(), 2);
        assert_eq!(Bench::new(&[r]).read(), r);
    }
}

/// The same reading with an error reported in it.
fn flagged(r: Reading) -> Reading {
    Reading { misread: true, ..r }
}

/// **One wrong reading decides nothing,** whichever of the three it is, what
/// it says wrong or that the chip reports an error in it: the verdict is the
/// one of the two that agree. A unit with a lock left open is not called
/// verified by one, and a locked one is not called open.
#[test]
fn one_wrong_reading_of_the_fuses_decides_nothing() {
    let holed = Reading {
        pad_jtag_off: false,
        ..provisioned()
    };
    let mut other_digest = provisioned();
    other_digest.keys[0].data[7] ^= 1;
    for (right, wrong) in [
        (holed, provisioned()),
        (provisioned(), holed),
        (provisioned(), blank()),
        (provisioned(), other_digest),
        (provisioned(), flagged(provisioned())),
        (holed, flagged(provisioned())),
        (blank(), flagged(blank())),
    ] {
        for at in 0..LOOKS {
            let mut looks = [right; LOOKS];
            looks[at] = wrong;
            let bench = Bench::new(&looks);
            assert_eq!(bench.read(), right, "wrong at {at}");
            assert!(bench.taken.get() <= LOOKS);
        }
    }
}

/// **Readings that never agree, or an error that stays, are a misread,**
/// after [`LOOKS`] of them: never provisioned and never blank, whatever they
/// say.
#[test]
fn fuses_that_do_not_read_well_are_a_misread() {
    let [mut one, mut two] = [provisioned(); 2];
    one.aggressive_revoke = !one.aggressive_revoke;
    two.keys[5].bits += 1;
    for looks in [
        vec![provisioned(), one, two],
        vec![flagged(provisioned())],
        vec![flagged(blank())],
        vec![flagged(waveshare())],
        // Two that agree, but with an error in one or both.
        vec![
            flagged(provisioned()),
            provisioned(),
            flagged(provisioned()),
        ],
        vec![provisioned(), flagged(provisioned()), one],
    ] {
        let bench = Bench::new(&looks);
        let r = bench.read();
        assert!(r.misread);
        assert_eq!(bench.taken.get(), LOOKS);
        let verdict = r.verdict();
        assert_eq!(verdict, Verdict::Misread);
        assert!(!verdict.is_closed());
        assert!(verdict.is_provisioned(), "treated as locked");
        assert_eq!(verdict.line(), "eFuse: read with errors");
    }
}
