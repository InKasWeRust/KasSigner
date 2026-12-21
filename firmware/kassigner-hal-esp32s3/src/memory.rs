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

//! Word access that reaches memory, for [`kassigner_hal::memory::Words`].
//!
//! The contract crate forbids `unsafe`, so the two volatile operations a
//! memory check needs live here; the check itself is in the firmware crate,
//! with no `unsafe` of its own.
//!
//! Its twin is the P4 crate's `memory.rs`, the same code word for word:
//! `unsafe` cannot move to the contract crate, and each chip crate stands
//! alone, so each keeps a copy. A change to one is made to both.

use kassigner_hal::memory::Words;

/// A slice of words, read and written volatile. Borrowed, so the caller
/// picks where it lives: a fresh stack array for internal RAM, a fresh heap
/// allocation for PSRAM. Neither has held a secret, and the check leaves
/// both zeroed.
pub struct Volatile<'a>(&'a mut [u32]);

impl<'a> Volatile<'a> {
    /// Wrap `words` for volatile access.
    pub fn new(words: &'a mut [u32]) -> Self {
        Self(words)
    }
}

impl Words for Volatile<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn write(&mut self, i: usize, value: u32) {
        // Indexed first, so an out-of-range `i` panics here, safely.
        let word = &mut self.0[i];
        // SAFETY: `word` is a valid, aligned, exclusive reference; volatile
        // only stops the compiler dropping or merging the store.
        unsafe { core::ptr::write_volatile(word, value) }
    }

    fn read(&self, i: usize) -> u32 {
        let word = &self.0[i];
        // SAFETY: as for `write`; volatile stops the compiler substituting
        // what it last stored.
        unsafe { core::ptr::read_volatile(word) }
    }
}

/// A place for one value that can be cleared to its last byte.
///
/// For what must leave nothing behind when it goes: the flow, after a wipe.
/// Dropping a value runs its fields' `Drop`s and no more; the bytes behind
/// an emptied `Option`'s tag, a struct's padding and every field with no
/// `Drop` of its own stay as they were, and those are what a unit's memory
/// showed after WIPED (20 December 2026): public keys, a fingerprint, the
/// working of a wallet's opening. Here the value is dropped where it
/// stands and then every byte of the place is written to zero, volatile,
/// so the write is not removed as dead.
///
/// The contract and firmware crates forbid `unsafe`, so this lives here,
/// as [`Volatile`] does, with its twin in the other chip crate.
///
/// `repr(C)`: the value's place comes first, so a test can read exactly its
/// bytes.
#[repr(C)]
pub struct Slot<T> {
    cell: core::mem::MaybeUninit<T>,
    full: bool,
}

impl<T> Slot<T> {
    /// An empty place.
    pub const fn empty() -> Self {
        Self {
            cell: core::mem::MaybeUninit::uninit(),
            full: false,
        }
    }

    /// Put what `make` returns in the place, clearing what was there
    /// first, and lend it. A function and not a value, so the value can be
    /// made where it will stand instead of in the caller's frame first: the
    /// flow is 19 KB.
    #[inline(always)]
    pub fn fill(&mut self, make: impl FnOnce() -> T) -> &mut T {
        self.clear();
        self.cell.write(make());
        // Full only once the value is written: if `make` unwound, a place
        // marked full would have zeros dropped as a value.
        self.full = true;
        // SAFETY: written on the line above, and not dropped since.
        unsafe { self.cell.assume_init_mut() }
    }

    /// Drop what the place holds, where it stands, and zero every byte of
    /// the place, held or not.
    pub fn clear(&mut self) {
        if core::mem::replace(&mut self.full, false) {
            // SAFETY: `full` says `fill` wrote a value that has not been
            // dropped; it is cleared first, so the value drops once.
            unsafe { self.cell.assume_init_drop() };
        }
        let at = self.cell.as_mut_ptr().cast::<u8>();
        for i in 0..core::mem::size_of::<T>() {
            // SAFETY: `at` is this place, `size_of::<T>()` bytes long and
            // owned here; a `MaybeUninit` may hold any bytes, zeros too.
            unsafe { at.add(i).write_volatile(0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl<T> Drop for Slot<T> {
    fn drop(&mut self) {
        self.clear();
    }
}
