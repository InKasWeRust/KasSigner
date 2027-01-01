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

//! Settings' Touch filter: whether it is on, and one button that turns it the
//! other way. The rule is [`crate::touch`]'s, its rows the board's.
//!
//! The button lies below those rows, so a quick tap turns the filter off as
//! well as on.

use super::band::Band;
use super::chrome::{buttons, card, corner, header, lit_edge, Nav};
use super::color::{ACCENT, CARD, TEAL, TEXT};
use super::scale::{bounds, Kit, Scale};
use crate::touch::Zone;

/// The screen's title.
pub const TITLE: &str = "TOUCH FILTER";

/// What a touch on the screen can land on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Nav(Nav),
    /// Turn it off, or on.
    Switch,
}

/// The button as drawn, in design pixels.
const SWITCH: (i32, i32, i32, i32) = (90, 160, 140, 34);

/// Where a target counts: the button and 5 design pixels round it.
pub const fn zone(scale: Scale, target: Target) -> Option<Zone> {
    match target {
        Target::Nav(nav @ (Nav::Back | Nav::Home)) => Some(corner(scale, nav)),
        Target::Nav(_) => None,
        Target::Switch => Some(scale.zone(85, 155, 150, 44)),
    }
}

/// What is under a point, if anything.
pub fn target(scale: Scale, x: u16, y: u16) -> Option<Target> {
    [
        Target::Nav(Nav::Back),
        Target::Nav(Nav::Home),
        Target::Switch,
    ]
    .into_iter()
    .find(|&t| zone(scale, t).is_some_and(|z| z.contains(x, y)))
}

/// The screen, with the filter `on` or off. `lit` is what is under a finger,
/// if anything.
pub fn draw(band: &mut Band<'_>, scale: Scale, kit: &Kit, on: bool, lit: Option<Target>) {
    header(band, scale, kit, TITLE);
    buttons(band, scale);
    let mid = scale.x(160);
    let (now, turn) = if on {
        ("On", "Turn off")
    } else {
        ("Off", "Turn on")
    };
    band.text_centered(kit.body, mid, scale.y(75), TEXT, "The filter is:");
    band.text_centered(kit.title, mid, scale.y(105), TEAL, now);

    let z = scale.zone(SWITCH.0, SWITCH.1, SWITCH.2, SWITCH.3);
    let (edge, thick) = if lit == Some(Target::Switch) {
        (ACCENT, lit_edge(scale))
    } else {
        (TEAL, 1)
    };
    card(band, z, scale.len(6), CARD, edge, thick);
    let (x, y, w, _) = bounds(z);
    band.text_centered(kit.body, x + w / 2, y + scale.len(22), TEXT, turn);
}
