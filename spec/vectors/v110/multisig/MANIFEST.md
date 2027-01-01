<!--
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
-->

# The multisig group vectors

What `kassigner-kaspa`'s `multisig` module is checked against: `45'` groups as
rusty-kaspa's own wallet makes them, unchanged from what it wrote.

## groups.json

Made by `rk-multisig-vectors`, a small tool built on rusty-kaspa at
`2607c4629fe3eddad4e957247c6955358fc96e04` (the commit tag `v2.3.0` points
at) with that commit's own `Cargo.lock`. Nothing in the tool builds an
address or sorts a key: for each group it opens a fresh in-memory wallet per
member and imports the group there with `import_multisig_with_mnemonic`
(`wallet/core/src/wallet/mod.rs`), as the wallet's CLI does. It writes what
that wallet stores and shows:

- `account_kpubs`: each mnemonic's account key, `m/45'/111111'/0'`
  (`create_xpub_from_mnemonic`), as a kpub.
- `groups`: the threshold and members; `stored_order_kpub`, the key order the
  wallet stored, the same in every member's wallet; and for each member its
  `cosigner_index` and the first three `receive` and `change` addresses its
  own address managers derive.
- `one_of_one_script_addresses`: the first three `receive` and `change`
  addresses of each key's 1-of-1 script, at branch 0, by rusty-kaspa's
  `create_multisig_address`. No rusty-kaspa wallet derives
  these for a group of one key (it gives the key's address, `kaspa:q…`); they
  are the addresses KasSigner v1.0.6 to v1.1.1 gave such a group.

The mnemonics are BIP39's published test mnemonics, with no passphrase.
Never send funds to their addresses.

Run as `cargo run --release > groups.json`; two runs give the same bytes.
The tool is kept outside the workspace: `src/main.rs` `51e08c4d`,
`mnemonics.inc` `2e79293e`, `Cargo.toml` `2bfbf7b2`, `Cargo.lock` `4741c398`
(SHA-256, first eight).

Read by `crates/kassigner-kaspa/tests/multisig_groups.rs`.
