// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Numbers from JavaScript, checked here for every function that takes one.
//!
//! An argument declared `u32` or `u64` reaches Rust already converted, with
//! nothing said. For a `u32` a missing one is 0, 1.5 is 1 and 2^32 + 5 is 5;
//! for a `u64` 2^64 + 5 is 5, -1 is the largest there is, and `"5"` is 5.
//! Declared [`U32`] or [`U64`] it arrives as JavaScript holds it, and [`u32`]
//! and [`u64`] take the exact value or throw `BadNumber { argument: ".." }`.
//!
//! On `wasm32` the two are JavaScript values that TypeScript sees as `number`
//! and `bigint`. Anywhere else they are the plain integers, so the host's
//! tests call the same functions as plain Rust.

use crate::Fault;

#[cfg(target_arch = "wasm32")]
mod js {
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    extern "C" {
        /// A `number`, not yet checked.
        #[wasm_bindgen(typescript_type = "number")]
        pub type U32;

        /// A `bigint`, not yet checked.
        #[wasm_bindgen(typescript_type = "bigint")]
        pub type U64;
    }

    /// `value` if it is a whole number; no other type is converted to one.
    fn whole(value: &JsValue) -> Option<f64> {
        value.as_f64().filter(|n| n.fract() == 0.0)
    }

    pub fn to_u32(value: U32) -> Option<u32> {
        whole(&value)
            .filter(|n| (0.0..=f64::from(u32::MAX)).contains(n))
            .map(|n| n as u32)
    }

    pub fn to_u64(value: U64) -> Option<u64> {
        u64::try_from(JsValue::from(value)).ok()
    }

    /// None for what is not a whole number; none within for a whole number
    /// that no `u8` holds.
    pub fn to_place(value: U32) -> Option<Option<u8>> {
        whole(&value).map(|n| (0.0..=f64::from(u8::MAX)).contains(&n).then_some(n as u8))
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod js {
    pub type U32 = u32;
    pub type U64 = u64;

    pub fn to_u32(value: U32) -> Option<u32> {
        Some(value)
    }

    pub fn to_u64(value: U64) -> Option<u64> {
        Some(value)
    }

    pub fn to_place(value: U32) -> Option<Option<u8>> {
        Some(u8::try_from(value).ok())
    }
}

pub use js::{U32, U64};

/// The refusal of `argument`, by the name the declarations give it.
fn bad(argument: &str) -> Fault {
    Fault(format!("BadNumber {{ argument: {argument:?} }}"))
}

/// `value` as a `u32`: a `Number`, whole and in range.
pub(crate) fn u32(argument: &str, value: U32) -> Result<u32, Fault> {
    js::to_u32(value).ok_or_else(|| bad(argument))
}

/// As [`u32`], for an argument that may be left out: `undefined` or `null`.
pub(crate) fn optional_u32(argument: &str, value: Option<U32>) -> Result<Option<u32>, Fault> {
    value.map(|value| u32(argument, value)).transpose()
}

/// `value` as a `u64`: a `BigInt` in range.
pub(crate) fn u64(argument: &str, value: U64) -> Result<u64, Fault> {
    js::to_u64(value).ok_or_else(|| bad(argument))
}

/// As [`u64`], for an argument that may be left out: `undefined` or `null`.
pub(crate) fn optional_u64(argument: &str, value: Option<U64>) -> Result<Option<u64>, Fault> {
    value.map(|value| u64(argument, value)).transpose()
}

/// `value` as a column or a row of a code: a whole `Number`, of any size and
/// sign. None for one outside 0 to 255, past every code there is, which is
/// light and not refused.
pub(crate) fn place(argument: &str, value: U32) -> Result<Option<u8>, Fault> {
    js::to_place(value).ok_or_else(|| bad(argument))
}
