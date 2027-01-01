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

//! A photo that outgrows what a unit reads as a backup is hidden in it: it is
//! refused before the card is asked to write, and one that just fits is not.
//! One that releases 1.1.0 to 1.1.3 wrote all the same still opens.

use super::*;
use crate::reopen::{at_home, opened_photo, p4, PHOTO};
use crate::stego::{
    at_preview, carrier, descriptor_type, export_left_nothing, hide_backup, to_stego, to_unhide,
    unhide,
};
use kassigner_fw::limits::{PHOTO_MAX, PHOTO_READ};
use kassigner_fw::ui::backup::{pick_zone_in, Pick};
use kassigner_protocol::stego::{Carrier, StegoError};

/// Grey noise of 96 by 96 whose Huffman tables give a smaller value a longer
/// code, and any value after a zero the longest. Picture makes values smaller
/// and some of them zero, so this photo grows by it. With the tables photos
/// have, it shrinks.
///
/// Made from a baseline JPEG of quality 96: its coefficients kept, and only the
/// AC table and the scan's codes written again. A code's length by its value's
/// size, after no zero: 10, 8, 6, 4, 2, 4, 8, 10, 12, 12 for sizes 1 to 10; 4
/// for the end of a block; 16 for all the rest.
const LONG_RUNS: &[u8] = include_bytes!("../fixtures/long_runs.jpg");

/// One of the descriptors under which it grows.
const DESCRIPTOR: &[u8] = b"Rocky 1933";

/// [`LONG_RUNS`] made `len` bytes long, by bytes after its end, as a photo
/// with a second image has.
fn photo_of(len: usize) -> Vec<u8> {
    let mut photo = LONG_RUNS.to_vec();
    photo.resize(len, 0x5A);
    photo
}

/// The seed in use hidden in `photo` by carrier `which`, on a card of its own.
fn hidden_in(f: &mut Flow<'_, 6>, photo: &[u8], which: usize) -> (Output, Sd) {
    let mut sd = card_with(&[(PHOTO, photo)]);
    at_preview(f, &mut sd, which, DESCRIPTOR);
    f.touch(answer(dialog::Target::Accept));
    f.touch(answer(dialog::Target::Cancel));
    let out = hide_backup(f, &mut sd);
    (out, sd)
}

/// What carrier `which` adds to the photo. The test's randomness is the same
/// each time, so it adds the same to a longer one.
fn growth(which: usize) -> usize {
    let mut m = Memory::new();
    let mut f = at_home(&mut m, true);
    let photo = photo_of(20_000);
    let (_, mut sd) = hidden_in(&mut f, &photo, which);
    let hidden = on_card(&mut sd, PHOTO);
    assert!(hidden.len() > photo.len(), "it grows, by carrier {which}");
    hidden.len() - photo.len()
}

/// A P4's memory, or an S3's.
fn memory(argon: bool) -> Memory {
    if argon {
        p4()
    } else {
        Memory::new()
    }
}

/// **A photo that comes out at exactly the limit is written, listed and opened
/// again**, by each carrier, on a P4 and on an S3.
#[test]
fn a_photo_that_just_fits_is_written_and_opens() {
    for (which, carrier) in Carrier::ALL.iter().enumerate() {
        let photo = photo_of(PHOTO_MAX - growth(which));
        for argon in [true, false] {
            let mut m = memory(argon);
            let mut f = at_home(&mut m, true);
            let (out, mut sd) = hidden_in(&mut f, &photo, which);
            assert_eq!(on_card(&mut sd, PHOTO).len(), PHOTO_MAX, "{carrier:?}");
            if argon {
                assert_eq!(out.screen, Screen::ReopenAsk { photo: true });
                read(&mut f);
                let out = opened_photo(&mut f, &mut sd, DESCRIPTOR);
                assert_eq!(out.screen, Screen::BackupChecked, "{carrier:?}");
            } else {
                assert_eq!(out.screen, Screen::StegoDone);
            }
            assert!(in_use_backed(&f), "{carrier:?}");
            drop(f);
            export_left_nothing(&m);

            // Listed, and opened, by a unit that holds nothing.
            let mut m = memory(argon);
            let mut f: Flow<'_, 6> = booted(&mut m, &[]);
            to_unhide(&mut f, &mut sd, PHOTO);
            f.step(item(&menu::DESCRIPTOR_SOURCE, 0), &mut Live);
            descriptor_type(&mut f, DESCRIPTOR);
            let out = unhide(&mut f, &mut sd);
            assert!(
                matches!(out.screen, Screen::StegoFound { carrier: c, .. } if c == *carrier),
                "{carrier:?}: {:?}",
                out.screen
            );
        }
    }
}

/// **One byte more is refused as too large, and nothing is written**, by each
/// carrier, on a P4 and on an S3: no card job is asked for, every block of the
/// card is as it was, the seed still has no backup, and nothing is left. It
/// goes back to the carriers, as any export that stops.
#[test]
fn a_photo_one_byte_over_is_refused_and_not_written() {
    for (which, carrier) in Carrier::ALL.iter().enumerate() {
        let photo = photo_of(PHOTO_MAX - growth(which) + 1);
        assert!(photo.len() <= PHOTO_MAX, "a photo the unit takes");
        for argon in [true, false] {
            let mut m = memory(argon);
            {
                let mut f = at_home(&mut m, true);
                let (out, sd) = hidden_in(&mut f, &photo, which);
                let why = Refusal::Stego(StegoError::TooLarge);
                assert_eq!(out.screen, Screen::Refused(why), "{carrier:?}");
                assert_eq!(why.words().0, "Photo too large");
                assert_eq!(out.command, None, "{carrier:?}");
                assert!(same_card(sd, card_with(&[(PHOTO, &photo)])), "{carrier:?}");
                assert!(!in_use_backed(&f), "{carrier:?}");
                assert_eq!((f.descriptor(), f.hint()), ("", ""));
                first_tick(&mut f);
                let now_us = f.now_us() + REFUSED_US;
                f.step(Event::Tick { now_us }, &mut Live);
                assert_eq!(f.state(), State::StegoCarrier);
            }
            export_left_nothing(&m);
        }
    }
}

/// **A photo over the limit with a backup in it is listed and opened**, by
/// each carrier, on a P4 and on an S3: one byte over, and the largest an
/// import takes. None of it stays in memory.
#[test]
fn a_photo_an_older_release_made_too_large_opens() {
    for (which, carrier) in Carrier::ALL.iter().enumerate() {
        let small = {
            let mut m = Memory::new();
            let mut f = at_home(&mut m, true);
            let (_, mut sd) = hidden_in(&mut f, &photo_of(20_000), which);
            on_card(&mut sd, PHOTO)
        };
        for len in [PHOTO_MAX + 1, PHOTO_READ] {
            let mut photo = small.clone();
            photo.resize(len, 0x5A);
            let mut sd = card_with(&[(PHOTO, &photo)]);
            for argon in [true, false] {
                let mut m = memory(argon);
                let mut f: Flow<'_, 6> = booted(&mut m, &[]);
                to_unhide(&mut f, &mut sd, PHOTO);
                f.step(item(&menu::DESCRIPTOR_SOURCE, 0), &mut Live);
                descriptor_type(&mut f, DESCRIPTOR);
                let out = unhide(&mut f, &mut sd);
                assert!(
                    matches!(out.screen, Screen::StegoFound { carrier: c, .. } if c == *carrier),
                    "{carrier:?}, {len}: {:?}",
                    out.screen
                );
                drop(f);
                assert!(m.photo.iter().all(|&b| b == 0), "{carrier:?}, {len}");
            }
        }
    }
}

/// An import lists a photo of the most it takes, and not one a byte larger.
#[test]
fn an_import_lists_photos_up_to_its_own_limit() {
    let largest = vec![0xFFu8; PHOTO_READ];
    let over = vec![0xFFu8; PHOTO_READ + 1];
    let mut sd = card_with(&[(b"OVER    JPG", &over), (PHOTO, &largest)]);
    let mut m = Memory::new();
    let mut f: Flow<'_, 6> = booted(&mut m, &[]);
    to_unhide(&mut f, &mut sd, PHOTO);
    assert_eq!(f.backups(), [*PHOTO]);
}

/// **Hiding takes no photo over [`PHOTO_MAX`]**, though an import does: it is
/// not listed, and one that is larger when it is read than when it was listed
/// is not read.
#[test]
fn hiding_lists_and_reads_photos_up_to_the_limit() {
    let largest = vec![0xFFu8; PHOTO_MAX];
    let over = vec![0xFFu8; PHOTO_MAX + 1];
    let mut sd = card_with(&[(b"OVER    JPG", &over), (PHOTO, &largest)]);
    let mut m = Memory::new();
    let mut f = at_home(&mut m, true);
    to_stego(&mut f);
    f.step(carrier(0), &mut Live);
    run_job(&mut f, &mut sd, Job::ListPhotos);
    assert_eq!(f.backups(), [*PHOTO]);
    assert_eq!(card::long_name(f.long_names(), 0), Some("ROCKY.JPG"));
    assert_eq!(card::long_name(f.long_names(), 1), None);

    let row = pick_zone_in(SCALE, 1, 0, false, Pick::Row(0)).unwrap();
    let out = f.step(tap_in(row), &mut Live);
    assert_eq!(out.command, Some(Command::Card(Job::Read)));
    let mut sd = card_with(&[(PHOTO, &over)]);
    let out = run_job(&mut f, &mut sd, Job::Read);
    let refused = Outcome::Failed(card::Error::Backup("File error"));
    assert_eq!(
        out.screen,
        Screen::CardDone {
            job: Job::Read,
            outcome: refused
        }
    );
}

/// Whether two cards hold the same in every block.
fn same_card(mut a: Sd, mut b: Sd) -> bool {
    use kassigner_fat32::block::{BlockDevice, BLOCK_SIZE};
    let (mut x, mut y) = ([0u8; BLOCK_SIZE], [0u8; BLOCK_SIZE]);
    a.blocks() == b.blocks()
        && (0..a.blocks()).all(|at| {
            a.read(at, &mut x).unwrap();
            b.read(at, &mut y).unwrap();
            x == y
        })
}
