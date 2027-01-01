// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A KSPT becoming a transaction, decided by the payload alone. Carrying one
//! on to a review and a signature is the device's, tested in `kassigner-fw`.

use kassigner_kaspa::tx::{CovenantBinding, Transaction, TransactionInput, TransactionOutput};
use kassigner_protocol::kspt;
use kassigner_protocol::kspt::transaction::{build, fill, matches, Error};
use kassigner_protocol::profile::Profile;

#[path = "../../../testkit/kspt_bytes.rs"]
pub mod kspt_bytes;
use kspt_bytes::payload_bytes;
#[path = "../../../testkit/transaction.rs"]
pub mod transaction;
use transaction::arrays;

const SPK: [u8; 34] = [0x20u8; 34];
const P: Profile = Profile::ESP32S3;

/// One field changed, in a transaction, an input or an output.
type ChangeTx = fn(&mut Transaction<'_>);
type ChangeInput = fn(&mut TransactionInput<'_>);
type ChangeOutput = fn(&mut TransactionOutput<'_>);

/// A payload becomes a transaction with the right values.
#[test]
fn a_payload_becomes_a_transaction() {
    let bytes = payload_bytes(&SPK, &[100_000], &[(60_000, None), (35_000, None)]);
    let k = kspt::parse(&bytes, &P).expect("parse");
    assert_eq!(k.num_inputs, 1);
    assert_eq!(k.num_outputs, 2);

    let (mut ins, mut outs) = arrays();
    let (ni, no) = fill(&k, &mut ins, &mut outs).expect("fill");
    assert_eq!((ni, no), (1, 2));

    let tx = build(&k, &ins[..ni], &outs[..no]);
    assert_eq!(tx.version, 1);
    assert_eq!(tx.inputs.len(), 1);
    assert_eq!(tx.inputs[0].utxo_entry.amount, 100_000);
    assert_eq!(tx.outputs[0].value, 60_000);
    assert_eq!(tx.outputs[1].value, 35_000);
}

/// The signature script is empty: a signature over a transaction carrying
/// its own signatures would commit to itself.
#[test]
fn inputs_carry_no_signature_script() {
    let bytes = payload_bytes(&SPK, &[10_000, 5_000], &[(12_000, None)]);
    let k = kspt::parse(&bytes, &P).expect("parse");
    let (mut ins, mut outs) = arrays();
    let (ni, no) = fill(&k, &mut ins, &mut outs).expect("fill");
    let tx = build(&k, &ins[..ni], &outs[..no]);

    for i in tx.inputs {
        assert!(i.signature_script.is_empty());
    }
}

/// An array too small says how much room is needed, before writing anything.
#[test]
fn a_short_array_reports_what_it_needs() {
    let bytes = payload_bytes(
        &SPK,
        &[1, 2, 3],
        &[(1, None), (2, None), (3, None), (4, None)],
    );
    let k = kspt::parse(&bytes, &P).expect("parse");

    let (mut ins, mut outs) = arrays();
    assert_eq!(
        fill(&k, &mut ins[..2], &mut outs).err(),
        Some(Error::TooManyInputs { needed: 3, room: 2 })
    );
    assert_eq!(
        fill(&k, &mut ins, &mut outs[..3]).err(),
        Some(Error::TooManyOutputs { needed: 4, room: 3 })
    );

    // Nothing was written, so a caller can size and retry.
    assert_eq!(ins[0].utxo_entry.amount, 0);

    assert!(fill(&k, &mut ins, &mut outs).is_ok());
}

/// A covenant record naming a missing output is refused by the parser,
/// before `fill`'s own check.
#[test]
fn a_covenant_for_a_missing_output_is_refused() {
    let mut bytes = payload_bytes(&SPK, &[50_000], &[(40_000, None)]);
    // A 0x43 record for output 5; the payload has one output.
    bytes.push(0x43);
    bytes.push(5);
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&[0xCD; 32]);

    assert!(matches!(
        kspt::parse(&bytes, &P),
        Err(kspt::KsptError::RecordIndexOutOfRange {
            marker: 0x43,
            index: 5,
            ..
        })
    ));
}

/// Several bindings all land, each on its own output.
#[test]
fn several_bindings_all_land() {
    let bytes = payload_bytes(
        &SPK,
        &[100_000],
        &[
            (20_000, Some([1u8; 32])),
            (20_000, Some([2u8; 32])),
            (20_000, Some([3u8; 32])),
        ],
    );
    let k = kspt::parse(&bytes, &P).expect("parse");
    let (mut ins, mut outs) = arrays();
    let (ni, no) = fill(&k, &mut ins, &mut outs).expect("fill");
    let tx = build(&k, &ins[..ni], &outs[..no]);

    for (i, o) in tx.outputs.iter().enumerate() {
        assert_eq!(
            o.covenant.map(|c| c.covenant_id),
            Some([(i + 1) as u8; 32]),
            "output {i}"
        );
    }
}

/// A payload is the transaction made of it and no other: one field changed,
/// any of them, and it is not. A reply's signatures are verified over the
/// reviewed transaction's hashes, so only this shows another body.
#[test]
fn a_payload_matches_its_own_transaction_only() {
    const OTHER_SPK: &[u8] = &[0x21; 34];
    let bytes = payload_bytes(
        &SPK,
        &[100_000, 50_000],
        &[(90_000, Some([0xC1; 32])), (40_000, None)],
    );
    let k = kspt::parse(&bytes, &P).expect("parse");
    let (mut ins, mut outs) = arrays();
    let (ni, no) = fill(&k, &mut ins, &mut outs).expect("fill");
    let tx = build(&k, &ins[..ni], &outs[..no]);
    assert!(matches(&k, &tx));

    let globals: [(&str, ChangeTx); 5] = [
        ("version", |t| t.version ^= 1),
        ("lock time", |t| t.lock_time += 1),
        ("subnetwork", |t| t.subnetwork_id[0] ^= 1),
        ("gas", |t| t.gas += 1),
        ("payload", |t| t.payload = &[0xAA]),
    ];
    for (what, change) in globals {
        let mut other = tx;
        change(&mut other);
        assert!(!matches(&k, &other), "{what}");
    }

    // On the second input, so a walk that stopped at the first would show.
    let inputs: [(&str, ChangeInput); 7] = [
        ("outpoint id", |i| {
            i.previous_outpoint.transaction_id[0] ^= 1;
        }),
        ("outpoint index", |i| i.previous_outpoint.index += 1),
        ("amount", |i| i.utxo_entry.amount += 1),
        ("sequence", |i| i.sequence += 1),
        ("signature operations", |i| i.sig_op_count += 1),
        ("script version", |i| {
            i.utxo_entry.script_public_key.version += 1;
        }),
        ("script", |i| {
            i.utxo_entry.script_public_key.script = OTHER_SPK;
        }),
    ];
    for (what, change) in inputs {
        let mut other = ins;
        change(&mut other[1]);
        let other = Transaction {
            inputs: &other[..ni],
            ..tx
        };
        assert!(!matches(&k, &other), "an input's {what}");
    }

    // Output 0 is bound and output 1 is not.
    let outputs: [(&str, usize, ChangeOutput); 6] = [
        ("value", 1, |o| o.value += 1),
        ("script version", 1, |o| o.script_public_key.version += 1),
        ("script", 1, |o| o.script_public_key.script = OTHER_SPK),
        ("covenant, dropped", 0, |o| o.covenant = None),
        ("covenant, another", 0, |o| {
            o.covenant = Some(CovenantBinding {
                authorizing_input: 0,
                covenant_id: [0xC2; 32],
            });
        }),
        ("covenant, added", 1, |o| {
            o.covenant = Some(CovenantBinding {
                authorizing_input: 0,
                covenant_id: [0xC1; 32],
            });
        }),
    ];
    for (what, at, change) in outputs {
        let mut other = outs;
        change(&mut other[at]);
        let other = Transaction {
            outputs: &other[..no],
            ..tx
        };
        assert!(!matches(&k, &other), "an output's {what}");
    }
}
