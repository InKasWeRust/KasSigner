// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The finisher over spends an app builds by hand.

use kassigner_kaspa::mass::{Cell, MassRates};
use kassigner_kaspa::script::unlock::PositionedSignature;
use kassigner_kaspa::subnets::SUBNETWORK_ID_NATIVE;
use kassigner_kaspa::tx::{
    Outpoint, ScriptPublicKey, Transaction, TransactionInput, TransactionOutput, UtxoEntry,
};
use kassigner_sdk::reply::{finish, FinishScratch, ReplyError, Spend};

/// A key's input with no signature is refused, not a panic, even when the
/// spend says it needs none.
#[test]
fn a_keys_input_with_no_signature_is_refused() {
    let mut script = [0u8; 34];
    script[0] = 0x20;
    script[1..33].fill(0x11);
    script[33] = 0xAC;
    let spk = ScriptPublicKey {
        version: 0,
        script: &script,
    };
    let mut inputs = [TransactionInput {
        previous_outpoint: Outpoint {
            transaction_id: [1; 32],
            index: 0,
        },
        sequence: 0,
        sig_op_count: 1,
        compute_budget: 0,
        signature_script: &[],
        utxo_entry: UtxoEntry {
            amount: 100_000_000,
            script_public_key: spk,
        },
    }];
    let outputs = [TransactionOutput {
        value: 99_000_000,
        script_public_key: spk,
        covenant: None,
    }];
    let header = Transaction {
        version: 0,
        inputs: &[],
        outputs: &[],
        lock_time: 0,
        subnetwork_id: SUBNETWORK_ID_NATIVE,
        gas: 0,
        payload: &[],
    };
    let spends = [Spend {
        need: 0,
        redeem: &[],
        signatures: &[],
        bound: false,
    }];
    let cell = Cell {
        plurality: 0,
        amount: 0,
    };
    let mut unlocks = [0u8; 256];
    let mut unlock_lens = [0usize; 1];
    let (mut cells_in, mut cells_out) = ([cell; 1], [cell; 1]);
    let scratch = FinishScratch {
        unlocks: &mut unlocks,
        unlock_lens: &mut unlock_lens,
        cells_in: &mut cells_in,
        cells_out: &mut cells_out,
    };
    let got = finish(
        &header,
        &mut inputs,
        &outputs,
        &spends,
        &MassRates::MAINNET,
        scratch,
    );
    assert_eq!(
        got.map(|_| ()),
        Err(ReplyError::Signatures {
            input: 0,
            have: 0,
            need: 1
        })
    );
}

/// One key's input of `amount` finished paying `paid` to one output.
fn finished(amount: u64, paid: u64) -> Result<u64, ReplyError> {
    let mut script = [0x11u8; 34];
    (script[0], script[33]) = (0x20, 0xAC);
    let spk = ScriptPublicKey {
        version: 0,
        script: &script,
    };
    let mut inputs = [TransactionInput {
        previous_outpoint: Outpoint {
            transaction_id: [1; 32],
            index: 0,
        },
        sequence: 0,
        sig_op_count: 1,
        compute_budget: 0,
        signature_script: &[],
        utxo_entry: UtxoEntry {
            amount,
            script_public_key: spk,
        },
    }];
    let outputs = [TransactionOutput {
        value: paid,
        script_public_key: spk,
        covenant: None,
    }];
    let header = Transaction {
        version: 0,
        inputs: &[],
        outputs: &[],
        lock_time: 0,
        subnetwork_id: SUBNETWORK_ID_NATIVE,
        gas: 0,
        payload: &[],
    };
    let signatures = [PositionedSignature {
        position: 0,
        sighash_type: 1,
        signature: &[7; 64],
    }];
    let spends = [Spend {
        need: 1,
        redeem: &[],
        signatures: &signatures,
        bound: false,
    }];
    let cell = Cell {
        plurality: 0,
        amount: 0,
    };
    let mut unlocks = [0u8; 256];
    let mut unlock_lens = [0usize; 1];
    let (mut cells_in, mut cells_out) = ([cell; 1], [cell; 1]);
    let scratch = FinishScratch {
        unlocks: &mut unlocks,
        unlock_lens: &mut unlock_lens,
        cells_in: &mut cells_in,
        cells_out: &mut cells_out,
    };
    finish(
        &header,
        &mut inputs,
        &outputs,
        &spends,
        &MassRates::MAINNET,
        scratch,
    )
    .map(|f| f.fee)
}

/// What a node would refuse is refused at finishing, by name: a fee one
/// sompi under the minimum relay fee, too much storage mass, a dust output.
#[test]
fn a_finished_transaction_a_node_would_refuse_is_refused() {
    let minimum = match finished(1_000_000_000, 999_999_999) {
        Err(ReplyError::FeeTooLow { fee: 1, minimum }) => minimum,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        finished(1_000_000_000, 1_000_000_000 - minimum),
        Ok(minimum)
    );
    assert_eq!(
        finished(1_000_000_000, 1_000_000_001 - minimum),
        Err(ReplyError::FeeTooLow {
            fee: minimum - 1,
            minimum
        })
    );
    // 10 KAS into 0.01: 1,000,000 grams for the output less 1,000 for the
    // input, over a block's 500,000.
    assert_eq!(
        finished(1_000_000_000, 1_000_000),
        Err(ReplyError::StorageMass { mass: 999_000 })
    );
    assert_eq!(
        finished(1_000_000_000, 1_000),
        Err(ReplyError::Dust { output: 0 })
    );
}
