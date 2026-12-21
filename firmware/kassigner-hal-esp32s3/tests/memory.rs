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

//! [`Slot`]: a value's place, cleared to its last byte.

use core::sync::atomic::{AtomicUsize, Ordering};

use kassigner_hal_esp32s3::memory::Slot;

static DROPS: AtomicUsize = AtomicUsize::new(0);

/// A value like the flow in what matters: a field emptied by moving its
/// value out (the bytes stay behind the tag), a field with no `Drop`, and
/// padding.
struct Held {
    waited: Option<[u8; 48]>,
    public: [u8; 32],
    small: u8,
    wide: u64,
}

impl Drop for Held {
    fn drop(&mut self) {
        DROPS.fetch_add(1, Ordering::SeqCst);
    }
}

/// Every byte of the value's place, which a `Slot` keeps first. For a
/// cleared slot only: a full one has padding, which holds no value.
fn bytes_of(slot: &Slot<Held>) -> Vec<u8> {
    let at = core::ptr::from_ref(slot).cast::<u8>();
    (0..core::mem::size_of::<Held>())
        // SAFETY: `slot` is a live reference, so its bytes are mapped. Read
        // only after `clear`, which wrote every one of them, so each holds
        // a value.
        .map(|i| unsafe { at.add(i).read_volatile() })
        .collect()
}

/// **Cleared, the place holds zeros and nothing else**: the value dropped
/// once, where it stood, then every byte written, the ones behind an
/// emptied tag and in fields with no `Drop` among them. Dropping alone
/// leaves those; a unit's memory after WIPED showed them.
#[test]
fn a_cleared_slot_is_zero_to_its_last_byte() {
    let mut slot = Slot::empty();
    let held = slot.fill(|| Held {
        waited: Some([0xA5; 48]),
        public: [0x5A; 32],
        small: 7,
        wide: u64::MAX,
    });
    // Moved out, as a seed handed on: the tag is emptied, the bytes stay.
    let taken = held.waited.take();
    assert_eq!(taken, Some([0xA5; 48]));
    assert_eq!(
        (held.public, held.small, held.wide),
        ([0x5A; 32], 7, u64::MAX)
    );

    let before = DROPS.load(Ordering::SeqCst);
    slot.clear();
    assert_eq!(DROPS.load(Ordering::SeqCst), before + 1, "dropped once");
    assert!(bytes_of(&slot).iter().all(|&b| b == 0), "zero, every byte");

    // Cleared again, or dropped: nothing more to drop.
    slot.clear();
    drop(slot);
    assert_eq!(DROPS.load(Ordering::SeqCst), before + 1);

    // Filled over a value: the first is dropped, the second held.
    let mut slot = Slot::empty();
    slot.fill(|| Held {
        waited: None,
        public: [1; 32],
        small: 1,
        wide: 1,
    });
    let before = DROPS.load(Ordering::SeqCst);
    let second = slot.fill(|| Held {
        waited: None,
        public: [2; 32],
        small: 2,
        wide: 2,
    });
    assert_eq!((second.public, second.small, second.wide), ([2; 32], 2, 2));
    assert_eq!(second.waited, None);
    assert_eq!(DROPS.load(Ordering::SeqCst), before + 1);
}
