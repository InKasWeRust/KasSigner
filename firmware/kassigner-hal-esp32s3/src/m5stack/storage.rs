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

//! [`BlockDevice`] for the M5's card, which shares a bus and a pin with the
//! display, and the session it lives in.
//!
//! [`with_card`] takes the bus from the display, power-cycles and
//! initialises the card, runs a closure with the [`M5Storage`] and gives the
//! bus back. There is no other way to get one, so a block access with the
//! pins still routed to SPI2, which would clock the display's D/C line as
//! card data, cannot be written. Nothing may draw inside the closure: the
//! display's pins are the card's until it returns.
//!
//! The power cycle, through [`pmu::set_rails`], is 300 ms off and 200 ms
//! on: the display's bus traffic may leave the card in a state no command
//! recovers. How the card is addressed and its size are read from its CSD as
//! it starts, so [`BlockDevice::blocks`] can bound every access; a card whose
//! CSD cannot be read is refused.

use embedded_hal::i2c::I2c;
use kassigner_fat32::block::{whole_blocks, BlockDevice, Error, BLOCK_SIZE};
use kassigner_hal::card::{start_up, Kind};
use kassigner_hal::timer::Timer;

use crate::systimer::SysTimer;

use super::pmu;
use super::sdspi::{self, SdError};

/// Card rail off for this long, so its capacitors drain.
const POWER_OFF_MS: u32 = 300;
/// Card rail on for this long before the first clock.
const POWER_ON_MS: u32 = 200;

/// The card, for the length of one session.
pub struct M5Storage {
    card: Kind,
    sectors: u32,
    failed_read: Option<FailedRead>,
}

/// Told of a read the driver failed: its own error, the first block and how
/// many.
pub type FailedRead = fn(SdError, u32, u32);

impl M5Storage {
    /// The card's kind, for a diagnostic screen; the driver handles byte or
    /// block addressing itself.
    pub fn card_type(&self) -> Kind {
        self.card
    }

    /// Tell `say` of every read that fails, for a bench's console: the
    /// trait's error keeps little of the driver's, and nothing at all is
    /// left of one that works when tried again.
    pub fn on_failed_read(&mut self, say: FailedRead) {
        self.failed_read = Some(say);
    }
}

impl M5Storage {
    /// A driver error on a transfer from `block` as the trait's. No card, no
    /// power, or a command that drew no answer (R1 `0xFF`, a card pulled
    /// mid-session) is `NotPresent`; a block the card's addresses do not
    /// reach is `OutOfRange`; anything else is `Io`. So is a stop with no
    /// answer: the card had just sent its blocks, and one that is gone does
    /// not answer the next read.
    fn map(&self, block: u32, e: SdError) -> Error {
        match e {
            SdError::Command {
                cmd: sdspi::CMD12, ..
            } => Error::Io,
            SdError::NoCard | SdError::Power | SdError::Command { r1: 0xFF, .. } => {
                Error::NotPresent
            }
            SdError::Address => Error::OutOfRange {
                block,
                blocks: self.sectors,
            },
            _ => Error::Io,
        }
    }

    /// As [`map`](Self::map), for a read of `count` blocks.
    fn map_read(&self, block: u32, count: u32, e: SdError) -> Error {
        if let Some(say) = self.failed_read {
            say(e, block, count);
        }
        self.map(block, e)
    }
}

impl BlockDevice for M5Storage {
    fn blocks(&self) -> u32 {
        self.sectors
    }

    fn read(&mut self, block: u32, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), Error> {
        self.check_range(block, 1)?;
        sdspi::read_block(self.card, block, buf).map_err(|e| self.map_read(block, 1, e))
    }

    fn write(&mut self, block: u32, data: &[u8; BLOCK_SIZE]) -> Result<(), Error> {
        self.check_range(block, 1)?;
        sdspi::write_block(self.card, block, data).map_err(|e| self.map(block, e))
    }

    /// Overridden: one CMD18 for the whole run rather than a command a block.
    fn read_many(&mut self, block: u32, out: &mut [u8]) -> Result<(), Error> {
        let count = whole_blocks(out.len())?;
        self.check_range(block, count)?;
        sdspi::read_blocks(self.card, block, out).map_err(|e| self.map_read(block, count, e))
    }

    /// Overridden, for the same reason, with CMD25.
    fn write_many(&mut self, block: u32, data: &[u8]) -> Result<(), Error> {
        let count = whole_blocks(data.len())?;
        self.check_range(block, count)?;
        sdspi::write_blocks(self.card, block, data).map_err(|e| self.map(block, e))
    }
}

/// Take the bus, power-cycle and initialise the card, run `f`, give the bus
/// back.
///
/// `i2c` reaches the card slot's rail. The bus is given back on every path,
/// failed ones included.
///
/// # Errors
///
/// `Power` if the rail would not switch, else what the card's
/// initialisation failed on. `f` returns its own errors in its value.
pub fn with_card<I, F, T>(i2c: &mut I, f: F) -> Result<T, SdError>
where
    I: I2c,
    F: FnOnce(&mut M5Storage) -> T,
{
    let mut timer = SysTimer;

    let saved = sdspi::save_and_reclaim();
    sdspi::float_pins();

    if pmu::set_rails(i2c, pmu::SD_CARD, false).is_err() {
        sdspi::restore(&saved);
        return Err(SdError::Power);
    }
    timer.delay_ms(POWER_OFF_MS);
    if pmu::set_rails(i2c, pmu::SD_CARD, true).is_err() {
        sdspi::restore(&saved);
        return Err(SdError::Power);
    }
    timer.delay_ms(POWER_ON_MS);

    sdspi::claim_pins();
    let started = start_up(
        &mut timer,
        |_, deadline| sdspi::init(deadline),
        |e| *e == SdError::Csd,
    );
    let (card, sectors) = match started {
        Ok(found) => found,
        Err(e) => {
            sdspi::restore(&saved);
            return Err(e);
        }
    };

    let mut storage = M5Storage {
        card,
        sectors,
        failed_read: None,
    };
    let result = f(&mut storage);

    sdspi::deselect();
    sdspi::restore(&saved);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A block that a byte-addressed card cannot be asked for is a wrong
    /// request, not a card that failed: nothing tries it again. Only a card
    /// whose size went unread lets one through to here. Refused before any
    /// register is touched, so it runs on a computer.
    #[test]
    fn a_block_past_the_last_address_is_a_wrong_request() {
        let mut card = M5Storage {
            card: Kind::SdV2Standard,
            sectors: 0,
            failed_read: None,
        };
        let block = 0x0080_0000;
        let wrong = Err(Error::OutOfRange { block, blocks: 0 });
        assert_eq!(card.read(block, &mut [0; BLOCK_SIZE]), wrong);
        assert_eq!(card.read_many(block, &mut [0; 2 * BLOCK_SIZE]), wrong);
    }

    /// Every read that fails is told once, with the driver's own error, the
    /// block and the count. A write is not.
    #[test]
    fn a_failed_read_is_told_with_the_drivers_error() {
        use core::sync::atomic::{AtomicU32, Ordering};
        static BLOCKS: AtomicU32 = AtomicU32::new(0);
        static CALLS: AtomicU32 = AtomicU32::new(0);
        let block = 0x0080_0000;
        let mut card = M5Storage {
            card: Kind::SdV2Standard,
            sectors: 0,
            failed_read: None,
        };
        card.on_failed_read(|e, block, count| {
            assert_eq!((e, block), (SdError::Address, 0x0080_0000));
            BLOCKS.store(count, Ordering::Relaxed);
            CALLS.fetch_add(1, Ordering::Relaxed);
        });
        let told = || {
            (
                CALLS.load(Ordering::Relaxed),
                BLOCKS.load(Ordering::Relaxed),
            )
        };
        assert!(card.read(block, &mut [0; BLOCK_SIZE]).is_err());
        assert_eq!(told(), (1, 1));
        assert!(card.read_many(block, &mut [0; 3 * BLOCK_SIZE]).is_err());
        assert_eq!(told(), (2, 3));
        assert!(card.write(block, &[0; BLOCK_SIZE]).is_err());
        assert!(card.write_many(block, &[0; 3 * BLOCK_SIZE]).is_err());
        assert_eq!(told(), (2, 3));
    }

    /// **A stop with no answer is a failed read, not a missing card:** the
    /// card had just sent its blocks. The read is then tried again, and a
    /// card that is gone does not answer that.
    #[test]
    fn a_stop_with_no_answer_is_not_a_missing_card() {
        let card = M5Storage {
            card: Kind::SdV2High,
            sectors: 0,
            failed_read: None,
        };
        let unanswered = |cmd| card.map(0, SdError::Command { cmd, r1: 0xFF });
        assert_eq!(unanswered(sdspi::CMD12), Error::Io);
        assert_eq!(unanswered(18), Error::NotPresent);
    }
}
