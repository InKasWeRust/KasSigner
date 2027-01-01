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

//! Which touches of this unit's panel are not to be believed at once: the
//! values of its touch filter. The rule is `kassigner_fw::touch::Tracker`'s,
//! the switch Settings'.
//!
//! One of these boards reports touches nobody made, almost all beginning on
//! the same rows. In its logs one that begins there, stays still and lasts
//! [`SHORTEST_US`] or more was almost never false. The cause is not known.
//!
//! Rows are the display's, 0 at the top, as [`super::touch::rotate`] gives
//! them.

/// Whether the filter is on at every start. Whoever builds for a board without
/// the fault can set it to `false`: Settings then turns it on until the next
/// start.
pub const ON_AT_START: bool = true;

/// The first row of the band, in it. Measured: almost all the touches nobody
/// made began on rows 108 to 130. The four rows more on each side are our own
/// margin.
pub const TOP: u16 = 104;

/// The last row of the band, in it. See [`TOP`].
pub const BOTTOM: u16 = 134;

/// How far a tap in the band may go from where it landed, across and down, in
/// pixels.
pub const STILL_PX: u16 = 6;

/// How long a tap in the band is reported, from its first report to its last.
pub const SHORTEST_US: u64 = 200_000;
