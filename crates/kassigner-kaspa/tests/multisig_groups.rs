// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `45'` groups against rusty-kaspa 2.3.0's own wallet: the vectors,
//! `spec/vectors/v110/multisig/groups.json`, are what that wallet stored and
//! showed for each member's import (see the folder's `MANIFEST.md`). Each is
//! rebuilt here from this crate's rules alone: the sort, the cosigner index,
//! the keys of an address and what it pays, one key included.

use kassigner_kaspa::address::{self, Prefix as Network, Version};
use kassigner_kaspa::bip32_public::ExtendedPublicKey;
use kassigner_kaspa::multisig::{
    address_keys, cosigner_index, payee, redeem_script, redeem_script_len, sort_cosigners,
    MultisigError, Payee, MAX_KEYS,
};
use kassigner_kaspa::script::redeem_hash;
use serde_json::Value;

const GROUPS: &str = include_str!("../../../spec/vectors/v110/multisig/groups.json");

fn vectors() -> Value {
    serde_json::from_str(GROUPS).expect("the group vectors parse")
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array()
        .expect("a list")
        .iter()
        .map(|t| t.as_str().expect("a string").to_owned())
        .collect()
}

fn key(text: &str) -> ExtendedPublicKey {
    ExtendedPublicKey::from_text(text.as_bytes())
        .expect("a kpub")
        .1
}

fn shown(version: Version, payload: &[u8; 32]) -> String {
    let mut out = [0u8; address::MAX_ADDRESS_LEN];
    let n = address::encode(Network::Mainnet, version, payload, &mut out).expect("an address");
    String::from_utf8(out[..n].to_vec()).unwrap()
}

/// The address at `cosigner`/`chain`/`index` of keys in cosigner order.
fn address_at(
    m: usize,
    keys: &[ExtendedPublicKey],
    cosigner: u32,
    chain: u32,
    index: u32,
) -> String {
    let mut xs = [[0u8; 32]; MAX_KEYS];
    let n = address_keys(keys, cosigner, chain, index, &mut xs).expect("keys");
    let p = payee(m, &xs[..n]).expect("a payee");
    shown(p.version(), p.payload())
}

/// Every group, every member's wallet: the order it stored, the cosigner
/// index it took, and its receive and change addresses.
#[test]
fn every_group_is_upstreams() {
    let v = vectors();
    let kpubs = texts(&v["account_kpubs"]);
    let groups = v["groups"].as_array().expect("groups");
    assert_eq!(groups.len(), 7);
    let mut one_key = 0;
    for g in groups {
        let m = g["required"].as_u64().unwrap() as usize;
        let members: Vec<usize> = g["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i.as_u64().unwrap() as usize)
            .collect();
        let mut sorted: Vec<&str> = members.iter().map(|&i| kpubs[i].as_str()).collect();
        sort_cosigners(&mut sorted);
        assert_eq!(
            sorted,
            texts(&g["stored_order_kpub"]),
            "{m} of {members:?}: order"
        );
        let keys: Vec<ExtendedPublicKey> = sorted.iter().map(|t| key(t)).collect();
        for w in g["wallets"].as_array().unwrap() {
            let me = w["member"].as_u64().unwrap() as usize;
            let cosigner = cosigner_index(&sorted, &kpubs[me]).expect("a member");
            assert_eq!(cosigner as u64, w["cosigner_index"].as_u64().unwrap());
            for (chain, name) in [(0u32, "receive"), (1, "change")] {
                for (index, want) in texts(&w[name]).iter().enumerate() {
                    let got = address_at(m, &keys, cosigner as u32, chain, index as u32);
                    assert_eq!(&got, want, "{m} of {members:?}, {me}: {name} {index}");
                }
            }
        }
        if members.len() == 1 {
            one_key += 1;
        }
    }
    assert_eq!(one_key, 2, "both one-key groups read");
}

/// A group of one key pays its key: a `kaspa:q` address, as upstream's
/// wallet shows; two keys or more pay a script, whatever the threshold.
#[test]
fn one_key_pays_the_key_more_pay_a_script() {
    let v = vectors();
    for g in v["groups"].as_array().unwrap() {
        let n = g["members"].as_array().unwrap().len();
        for w in g["wallets"].as_array().unwrap() {
            for a in texts(&w["receive"]).iter().chain(&texts(&w["change"])) {
                let want = if n == 1 { "kaspa:q" } else { "kaspa:p" };
                assert!(a.starts_with(want), "{n} keys: {a}");
            }
        }
    }
    let x = [7u8; 32];
    assert_eq!(payee(1, &[x]), Ok(Payee::Key(x)));
    assert!(matches!(
        payee(1, &[x, [8u8; 32]]),
        Ok(Payee::ScriptHash(_))
    ));
}

/// A group past the most keys the engine checks has no address; one at the
/// limit has.
#[test]
fn a_group_past_the_engines_limit_pays_nothing() {
    let keys: Vec<[u8; 32]> = (0..=MAX_KEYS).map(|i| [i as u8 + 1; 32]).collect();
    assert_eq!(keys.len(), 21);
    assert!(matches!(
        payee(20, &keys[..MAX_KEYS]),
        Ok(Payee::ScriptHash(_))
    ));
    for m in [1, 20, 21] {
        assert_eq!(payee(m, &keys), Err(MultisigError::BufferTooSmall), "{m}");
    }
}

/// The 1-of-1 script's address of each key at branch 0, as upstream's
/// `create_multisig_address` makes it: the address releases v1.0.6 to
/// v1.1.1 gave a group of one key.
#[test]
fn the_old_one_of_one_address_is_upstreams_script() {
    let v = vectors();
    let kpubs = texts(&v["account_kpubs"]);
    for row in v["one_of_one_script_addresses"].as_array().unwrap() {
        let k = key(&kpubs[row["mnemonic"].as_u64().unwrap() as usize]);
        for (chain, name) in [(0u32, "receive"), (1, "change")] {
            for (index, want) in texts(&row[name]).iter().enumerate() {
                let mut xs = [[0u8; 32]; 1];
                address_keys(&[k], 0, chain, index as u32, &mut xs).unwrap();
                let mut script = [0u8; redeem_script_len(1, 1)];
                let len = redeem_script(1, &xs, &mut script).unwrap();
                assert_eq!(
                    &shown(Version::ScriptHash, &redeem_hash(&script[..len])),
                    want
                );
            }
        }
    }
}
