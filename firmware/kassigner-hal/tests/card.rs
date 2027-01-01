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

//! How a block is addressed on each kind of card, and how often a card is
//! started.

use core::cell::Cell;

use kassigner_hal::card::{start_up, Kind};
use kassigner_hal::timer::Timer;

/// The last block whose byte offset fits 32 bits.
const LAST_BYTE_ADDRESSED: u32 = u32::MAX / 512;

#[test]
fn a_block_addressed_card_takes_the_block_itself() {
    for block in [0, 1, LAST_BYTE_ADDRESSED + 1, u32::MAX] {
        assert_eq!(Kind::SdV2High.address(block), Some(block));
    }
}

#[test]
fn a_byte_addressed_card_takes_the_byte_offset() {
    for kind in [Kind::SdV1, Kind::SdV2Standard] {
        assert_eq!(kind.address(0), Some(0));
        assert_eq!(kind.address(1), Some(512));
        assert_eq!(kind.address(3_906_249), Some(3_906_249 * 512));
        assert_eq!(
            kind.address(LAST_BYTE_ADDRESSED),
            Some(LAST_BYTE_ADDRESSED * 512)
        );
    }
}

/// Clamped to the last byte address, a read of block 8,388,608 would come
/// back as part of block 8,388,607.
#[test]
fn a_byte_offset_past_32_bits_is_refused_not_clamped() {
    for kind in [Kind::SdV1, Kind::SdV2Standard] {
        for block in [LAST_BYTE_ADDRESSED + 1, 1 << 30, u32::MAX] {
            assert_eq!(kind.address(block), None, "{kind:?} block {block}");
        }
    }
}

/// The CSD alone says how a card is addressed; CMD8's answer only tells the
/// two byte-addressed kinds apart.
#[test]
fn the_csd_decides_the_addressing() {
    for v2 in [false, true] {
        assert_eq!(Kind::new(v2, true), Kind::SdV2High);
    }
    assert_eq!(Kind::new(true, false), Kind::SdV2Standard);
    assert_eq!(Kind::new(false, false), Kind::SdV1);
}

#[derive(Default)]
struct Clock(Cell<u64>);

impl Timer for Clock {
    fn now_us(&self) -> u64 {
        self.0.get()
    }
    fn delay_us(&mut self, us: u32) {
        self.0.set(self.0.get() + u64::from(us));
    }
}

const CSD: &str = "CSD";

/// Starts a card whose `n`th start answers `answers[n]` after `ms`: what
/// came of it, and how many starts it took.
fn starts(ms: u32, answers: &[Result<u8, &'static str>]) -> (Result<u8, &'static str>, usize) {
    let mut n = 0;
    let got = start_up(
        &mut Clock::default(),
        |clock, _| {
            clock.delay_ms(ms);
            n += 1;
            answers[n - 1]
        },
        |e| *e == CSD,
    );
    (got, n)
}

#[test]
fn a_card_whose_csd_was_not_read_is_started_three_times_in_all() {
    assert_eq!(starts(100, &[Ok(7)]), (Ok(7), 1));
    assert_eq!(starts(100, &[Err(CSD), Err(CSD), Ok(7)]), (Ok(7), 3));
    assert_eq!(starts(100, &[Err(CSD); 4]), (Err(CSD), 3));
}

/// An empty slot is not looked at three times.
#[test]
fn any_other_failure_is_not_tried_again() {
    assert_eq!(starts(100, &[Err("none"), Ok(7)]), (Err("none"), 1));
    assert_eq!(
        starts(100, &[Err(CSD), Err("none"), Ok(7)]),
        (Err("none"), 2)
    );
}

#[test]
fn no_start_begins_past_the_time_limit() {
    assert_eq!(starts(3_000, &[Err(CSD); 4]), (Err(CSD), 2));
    assert_eq!(starts(5_000, &[Err(CSD); 4]), (Err(CSD), 1));
}

/// The deadline is one for all the starts, not one each: a card that takes
/// long to be ready every time is not waited for three times over.
#[test]
fn every_start_is_given_the_same_deadline() {
    let mut clock = Clock::default();
    let mut left = Vec::new();
    let got: Result<(), _> = start_up(
        &mut clock,
        |clock, deadline| {
            left.push(deadline.remaining_us(clock));
            clock.delay_ms(2_000);
            Err(CSD)
        },
        |e| *e == CSD,
    );
    assert_eq!(got, Err(CSD));
    assert_eq!(left, [5_000_000, 3_000_000, 1_000_000]);
}
