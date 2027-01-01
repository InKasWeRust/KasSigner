// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// The watch-only browser package under Node.js, run by `build.sh watch`:
// what it keeps works, and nothing that builds, checks, finishes or sends a
// transaction is in it.
//
//   node check-watch.mjs <the package's dir> <spec/vectors/v110>

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [pkg, vectors] = process.argv.slice(2);
const sdk = await import(pathToFileURL(join(pkg, "kassigner_sdk.js")).href);
sdk.initSync({ module: readFileSync(join(pkg, "kassigner_sdk_bg.wasm")) });

function check(ok, what) {
  if (!ok) throw new Error(`check failed: ${what}`);
}
const same = (a, b) => a.length === b.length && a.every((x, k) => x === b[k]);

const ABANDON12_KPUB44 =
  "kpub2JXpdok4yzBUdLiywgMbE36ixpEnffDhG31kJpRextvhpBQgBJVPcQJ7A99JryUvi8JNBcnzGoiu4qbGcvCfpY1T2RWndCaUjJqhwDSUNw8";
const KAS = 100_000_000n;
const p = sdk.Profile.esp32s3();
check(p.maxInputs === 32 && p.maxFrames === 64, "the ESP32-S3 profile");

// Import and addresses.
const i = sdk.readImport(new TextEncoder().encode(ABANDON12_KPUB44));
check(i.kind === "account" && i.account !== undefined, "an account imported");
const a = i.account;
const receive0 = a.address(0, 0);
check(receive0.startsWith("kaspa:q"), receive0);
check(sdk.addressOfScript(a.script(0, 0)) === receive0, "the address of a script");
check(same(sdk.scriptOfAddress(receive0), a.script(0, 0)), "the script of an address");

// A vault of one key pays its key, as rusty-kaspa 2.3.0's own wallet makes the
// address (spec/vectors/v110/multisig); its old 1-of-1 address, the one
// v1.0.6 to v1.1.1 gave, is still made.
const groups = JSON.parse(readFileSync(join(vectors, "multisig", "groups.json"), "utf8"));
const one = sdk.Group.fromDescriptor(`multi_hd45(1,${groups.account_kpubs[0]})`);
check(one.paysAKey && one.address(0, 0, 0) === groups.groups[0].wallets[0].receive[0], "a vault of one key pays its key");
check(one.script(0, 0, 0).length === 34, "its key's script");
check(one.oneOfOneAddress(0, 0, 0) === groups.one_of_one_script_addresses[0].receive[0], "its old 1-of-1 address");

// A mining reward waits to mature.
const mined = 90_000_000n;
const reward = sdk.Coin.withEntry("01".repeat(32), 1, 3n * KAS, mined, true);
check(reward.spendableAt(mined + 999n) === false, "a mining reward not yet matured");
check(reward.spendableAt(mined + 1_000n) === true, "a mining reward matured");

// A signed message, checked as a unit checks one.
const record = new Uint8Array(readFileSync(join(vectors, "sdk", "message.record")));
const verified = sdk.verifyMessage(record);
check(verified.record.address.startsWith("kaspa:q"), "a signed message verified");

// A card made, backed up and read back, its backup as the codes a unit reads.
const card = sdk.Card.savings(receive0, undefined, 1, 1, 2030, 12, 30);
const line = card.backup();
check(line.startsWith("savings_v1("), line);
const again = sdk.Card.fromBackup(line);
check(again.address() === card.address() && again.owner() === receive0, "a card read back");
check(card.signer(a, 20).index === 0, "the card's key found in the account");
check(sdk.codes(new TextEncoder().encode(line), "opaque", p).frames >= 1, "the backup's codes");

// A node is asked, never told: its reads are here, its submit is not.
const node = new sdk.Node("borsh");
check(node.getServerInfo(1).length > 0, "a node's server info request");
check(node.getUtxosByAddresses(2, [receive0]).length > 0, "a node's coins request");
const covenant = "c0".repeat(32);
check(node.getUtxosByCovenantIds(3, [covenant], [a.script(0, 0)]).length > 0, "a covenant's coins request");
const answered = (name) => node.read(new Uint8Array(readFileSync(join(vectors, "node", name))));
const paged = answered("covenant_utxos.reply.borsh");
check(paged.utxos.length === 6 && paged.nextCursor.startsWith("{"), "a page of them");
check(answered("covenant_utxos_no_index.error.borsh").missingIndex === "covenant", "no covenant index");
check(node.submitTransaction === undefined, "Node.submitTransaction is not in the watch-only package");

// Numbers from JavaScript, as in `check.mjs`: a `u32` takes a whole `Number` in
// range and a `u64` a `BigInt` in range, and anything else is refused by the
// argument's name.
function badNumber(argument, values, f) {
  for (const value of values) {
    let said = "nothing";
    try {
      f(value);
    } catch (e) {
      said = e.message;
    }
    check(said === `BadNumber { argument: "${argument}" }`, `${argument} of ${typeof value} ${String(value)}: ${said}`);
  }
}
const NOT_U32 = [undefined, null, NaN, Infinity, 1.5, -1, 2 ** 32, 2 ** 32 + 5, "3", "x", "", true, {}, [4], 5n];
const NOT_U64 = [undefined, null, 5, 1.5, "5", true, {}, -1n, 2n ** 64n, 2n ** 64n + KAS];
const id = "01".repeat(32);
const shown = sdk.codes(new Uint8Array(5), "opaque", p);
badNumber("chain", NOT_U32, (x) => a.address(x, 0));
badNumber("index", NOT_U32, (x) => a.address(0, x));
badNumber("cosigner", NOT_U32, (x) => one.address(x, 0, 0));
badNumber("index", NOT_U32, (x) => one.oneOfOneAddress(0, 0, x));
badNumber("index", NOT_U32, (x) => new sdk.Coin(id, x, KAS));
badNumber("amount", NOT_U64, (x) => new sdk.Coin(id, 0, x));
badNumber("block_daa_score", NOT_U64, (x) => sdk.Coin.withEntry(id, 0, KAS, x, true));
badNumber("daa_score", NOT_U64, (x) => reward.spendableAt(x));
badNumber("day", NOT_U32, (x) => sdk.Card.savings(receive0, undefined, x, 1, 2030, 12, 30));
badNumber("minute", NOT_U32, (x) => sdk.Card.savings(receive0, undefined, 1, 1, 2030, 12, x));
badNumber("depth", NOT_U32, (x) => card.signer(a, x));
badNumber("slot", NOT_U32, (x) => new sdk.Reader(p, x));
badNumber("index", NOT_U32, (x) => shown.bytes(x));
badNumber("module", NOT_U32, (x) => shown.matrix(0).svg(x));
badNumber("denom", NOT_U32, (x) => sdk.decodeQr(new Uint8Array(100), 10, 10, x));
badNumber("id", NOT_U32, (x) => node.getFeeEstimate(x));
const given = (all) => all.filter((x) => x !== undefined && x !== null); // left out, an option is none
badNumber("id", NOT_U32, (x) => node.getUtxosByCovenantIds(x, [covenant], []));
badNumber("from_daa_score", given(NOT_U64), (x) => node.getUtxosByCovenantIds(1, [covenant], [], x));
badNumber("to_daa_score", given(NOT_U64), (x) => node.getUtxosByCovenantIds(1, [covenant], [], 1n, x));
badNumber("budget", given(NOT_U32), (x) => node.getUtxosByCovenantIds(1, [covenant], [], 1n, 2n, undefined, x));
const U32_MAX = 2 ** 32 - 1, U64_MAX = 2n ** 64n - 1n;
const most = sdk.Coin.withEntry(id, U32_MAX, U64_MAX, U64_MAX, true);
check(most.index === U32_MAX && most.amount === U64_MAX && most.blockDaaScore === U64_MAX, "the largest numbers");
const module0 = shown.matrix(0);
check(module0.dark(0, 0), "the corner of a code is dark");
for (const far of [module0.size, 255, 256, 2 ** 32, -1, -256])
  check(!module0.dark(far, 0) && !module0.dark(0, far), `light at ${far}`);
badNumber("x", [undefined, null, NaN, Infinity, 0.5, "0", 0n], (x) => module0.dark(x, 0));

// Nothing that builds, checks, finishes or sends a transaction: what the
// package exports is this and no more. A name added to the package is added
// here once it is known to belong in the one that only watches.
const MAY_HAVE = [
  "Account", "Answer", "Bucket", "Card", "CardSigner", "Codes", "Coin", "FeeEstimate", "Group", "Imported",
  "Kcc3Address", "Matrix", "Node", "Profile", "Reader", "Record", "ServerInfo", "Taken", "Utxo", "Verified",
  "addressOfScript", "codes", "decodeQr", "default", "initSync", "isText", "messageCodes", "readImport",
  "scriptOfAddress", "verifyMessage", "verifyMessageAgainst", "version",
];
const has = Object.keys(sdk);
const extra = has.filter((name) => !MAY_HAVE.includes(name));
const missing = MAY_HAVE.filter((name) => !has.includes(name));
check(extra.length === 0, `not for the watch-only package: ${extra.join(", ")}`);
check(missing.length === 0, `missing from the watch-only package: ${missing.join(", ")}`);

console.log("the watch-only package: it watches, and holds nothing a transaction is made or sent with");
