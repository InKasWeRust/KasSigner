// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Coins by covenant id, in pages: `getUtxosByCovenantIds`. Each answer is a
//! [`Page`] of coins and the [`Cursor`] the next one starts at, which goes back
//! to the node in the next request, the rest of it the same.

use super::writing::{length, put};
use super::*;

/// The most covenant ids or scripts a node takes in a request, and the most
/// work it does for a page, unless run with `--unsaferpc`: upstream's
/// `MAX_SAFE_GET_UTXOS_BY_COVENANT_IDS_FILTER_COUNT` and
/// `MAX_SAFE_GET_UTXOS_BY_COVENANT_IDS_DB_OPS` (`rpc/core/src/api/rpc.rs`). A
/// page has no more coins than that work. More is neither asked for nor read.
pub const MAX_PAGE: usize = 5_000;

/// Where a page starts: upstream's `RpcGetUtxosByCovenantIdsCursor`. A node
/// reads it only with the same covenant ids, scripts and scores it was given
/// for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor<'a> {
    pub covenant_id: [u8; 32],
    pub daa_score: u64,
    pub script_version: u16,
    pub script: Bytes<'a>,
    pub outpoint: Outpoint,
}

impl<'a> Cursor<'a> {
    /// A cursor [`Cursor::text`] wrote.
    ///
    /// # Errors
    ///
    /// `Malformed { at }` for any other text.
    pub fn read(text: &'a [u8]) -> Result<Cursor<'a>, WrpcError> {
        json::document(text)
            .and_then(|span| Cursor::json(text, span))
            .map_err(malformed)
    }

    /// As text to keep and [`Cursor::read`] again, into `out`: its length.
    /// The text is the node's own JSON, whichever encoding brought it.
    ///
    /// # Errors
    ///
    /// `BufferTooSmall` under [`Cursor::text_len`].
    pub fn text(&self, out: &mut [u8]) -> Result<usize, WrpcError> {
        let mut s = Sink::writing(out);
        self.write_json(&mut s)?;
        Ok(s.len())
    }

    /// Bytes [`Cursor::text`] writes.
    ///
    /// # Errors
    ///
    /// None in practice: it has no buffer to run out of.
    pub fn text_len(&self) -> Result<usize, WrpcError> {
        let mut s = Sink::measure();
        self.write_json(&mut s)?;
        Ok(s.len())
    }

    /// As a request carries it: the plain struct, with none of the versions
    /// and payloads of the one in an answer.
    pub(super) fn write_borsh(&self, s: &mut Sink<'_>) -> Result<(), WrpcError> {
        put(s, &self.covenant_id)?;
        put(s, &self.daa_score.to_le_bytes())?;
        put(s, &self.script_version.to_le_bytes())?;
        put(s, &length(self.script.len())?)?;
        self.script.iter().try_for_each(|b| put(s, &[b]))?;
        put(s, &self.outpoint.transaction_id)?;
        put(s, &self.outpoint.index.to_le_bytes())
    }

    pub(super) fn write_json(&self, s: &mut Sink<'_>) -> Result<(), WrpcError> {
        put(s, b"{\"startCovenantId\":")?;
        s.hex(&self.covenant_id)?;
        put(s, b",\"startDaaScore\":")?;
        s.number(self.daa_score)?;
        put(s, b",\"startScriptPublicKey\":\"")?;
        s.hex_bare(&self.script_version.to_be_bytes())?;
        self.script.iter().try_for_each(|b| s.hex_bare(&[b]))?;
        put(s, b"\",\"startOutpoint\":{\"transactionId\":")?;
        s.hex(&self.outpoint.transaction_id)?;
        put(s, b",\"index\":")?;
        s.number(u64::from(self.outpoint.index))?;
        put(s, b"}}")
    }

    fn borsh(r: &mut Reader<'a>) -> Result<Cursor<'a>, At> {
        let _version = r.u8()?;
        Ok(Cursor {
            covenant_id: r.array()?,
            daa_score: r.u64()?,
            script_version: r.u16()?,
            script: Bytes::raw(r.vec()?),
            outpoint: outpoint_borsh(&mut r.payload()?)?,
        })
    }

    fn json(m: &'a [u8], span: Span) -> Result<Cursor<'a>, At> {
        let field = |key| json::required(m, span, key);
        let (script_version, script) = script_json(m, field("startScriptPublicKey")?)?;
        Ok(Cursor {
            covenant_id: hash(m, field("startCovenantId")?)?,
            daa_score: json::u64_at(m, field("startDaaScore")?)?,
            script_version,
            script,
            outpoint: outpoint_json(m, field("startOutpoint")?)?,
        })
    }
}

/// The reply to `getUtxosByCovenantIds`: upstream's
/// `GetUtxosByCovenantIdsResponse`.
#[derive(Clone, Debug)]
pub struct Page<'a> {
    /// The page's coins, [`MAX_PAGE`] at most.
    pub utxos: Utxos<'a>,
    /// Where the next page starts; none on the last. A page can hold no coins
    /// and have a next one, as the node stops at its budget of work: only the
    /// cursor says that there is no more.
    pub next_cursor: Option<Cursor<'a>>,
}

impl<'a> Page<'a> {
    pub(super) fn borsh(r: &mut Reader<'a>) -> Result<Page<'a>, At> {
        // Past the version and the list's length: where the count is.
        let at = r.at() + 6;
        let utxos = Utxos::borsh(r)?;
        let utxos = at_most_a_page(utxos, at)?;
        // An `Option` written by `serialize!`: a payload of the tag and, if
        // there is one, the value's own payload.
        let mut next = r.payload()?;
        Ok(Page {
            utxos,
            next_cursor: if next.some()? {
                Some(Cursor::borsh(&mut next.payload()?)?)
            } else {
                None
            },
        })
    }

    pub(super) fn json(m: &'a [u8], span: Span) -> Result<Page<'a>, At> {
        let entries = json::required(m, span, "entries")?;
        Ok(Page {
            utxos: at_most_a_page(Utxos::json(m, span)?, entries.0)?,
            next_cursor: json::optional(m, span, "nextCursor")?
                .map(|c| Cursor::json(m, c))
                .transpose()?,
        })
    }
}

/// The coins of a page, every one read once, if no more than one holds; `at`
/// is where their number is.
fn at_most_a_page(utxos: Utxos<'_>, at: At) -> Result<Utxos<'_>, At> {
    if utxos.len() > MAX_PAGE {
        return Err(at);
    }
    utxos.checked_to_its_end()
}

/// An index a node keeps only when told to, without which some calls are
/// refused. A node keeps the second only beside the first, and one with
/// neither names the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Index {
    /// `--utxoindex`: every call that lists coins.
    Utxo,
    /// `--covenant-index`: `getUtxosByCovenantIds`.
    Covenant,
}

impl Index {
    /// The words a node refuses with: upstream's `RpcError::NoUtxoIndex` and
    /// `NoCovenantIndex`.
    const fn refusal(self) -> &'static str {
        match self {
            Index::Utxo => "Method unavailable. Run the node with the --utxoindex argument.",
            Index::Covenant => {
                "Method unavailable. Run the node with the --covenant-index argument."
            }
        }
    }

    pub(super) fn missing(error: &Text<'_>) -> Option<Index> {
        [Index::Utxo, Index::Covenant]
            .into_iter()
            .find(|i| error.chars().eq(i.refusal().chars()))
    }
}
