// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// The browser package under Node.js, run by `build.sh`: the native
// binding's `check.py` round over the SDK's vectors and a node's wRPC over
// the node vectors, every value as an app passes and gets it, and the numbers
// JavaScript would turn into others refused.
//
//   node check.mjs <the package's dir> <spec/vectors/v110>

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [pkg, vectors] = process.argv.slice(2);
const sdk = await import(pathToFileURL(join(pkg, "kassigner_sdk.js")).href);
sdk.initSync({ module: readFileSync(join(pkg, "kassigner_sdk_bg.wasm")) });

const vector = (dir, name) => new Uint8Array(readFileSync(join(vectors, dir, name)));
const v = (name) => vector("sdk", name);
const same = (a, b) => a.length === b.length && a.every((x, k) => x === b[k]);
function check(ok, what) {
  if (!ok) throw new Error(`check failed: ${what}`);
}
function throws(f, name) {
  try {
    f();
  } catch (e) {
    check(e.message === name || e.message.startsWith(name), `${name}, not ${e.message}`);
    return;
  }
  throw new Error(`check failed: ${name} was not thrown`);
}

const ABANDON12_KPUB44 =
  "kpub2JXpdok4yzBUdLiywgMbE36ixpEnffDhG31kJpRextvhpBQgBJVPcQJ7A99JryUvi8JNBcnzGoiu4qbGcvCfpY1T2RWndCaUjJqhwDSUNw8";
const KAS = 100_000_000n;
const p = sdk.Profile.esp32s3();
const rates = sdk.Rates.mainnet();
check(p.maxInputs === 32 && p.maxFrames === 64, "the ESP32-S3 profile");
check(
  sdk.codes(new Uint8Array(300), "opaque", p).periodMs === 600 &&
    sdk.codes(new Uint8Array(1000), "opaque", p).periodMs === 850,
  "the frame period follows the version",
);

// Import and addresses.
const i = sdk.readImport(new TextEncoder().encode(ABANDON12_KPUB44));
check(i.kind === "account" && i.account !== undefined, "an account imported");
const a = i.account;
const receive0 = a.address(0, 0);
check(receive0.startsWith("kaspa:q"), receive0);
check(sdk.addressOfScript(a.script(0, 0)) === receive0, "the address of a script");
check(same(sdk.scriptOfAddress(receive0), a.script(0, 0)), "the script of an address");

// A request: the vector's, byte for byte.
const single = v("single.request");
const s = sdk.summary(single, p);
check(s.inputs === 2 && s.totalIn === 5n * KAS && s.outputs.length === 2, "the summary");
const coin = (n, amount) => new sdk.Coin(n.toString(16).padStart(2, "0").repeat(32), n, amount);
const b = new sdk.RequestBuilder();
b.spendAccount(a, 0, 0, coin(1, 3n * KAS));
b.spendAccount(a, 1, 3, coin(2, 2n * KAS));
b.payScript(s.outputs[0].script, 4n * KAS);
b.changeToAccount(a, 1, 4);
const r = b.build(100n, rates, p);
check(same(r.bytes, single), "the builder builds the vector");
check(r.signatures === 2 && r.change === s.outputs[1].value, "its change");

// Its codes back through the reader, each matrix rasterized and read by
// the unit's decoder.
const c = sdk.codes(single, "kspt", p);
const reader = new sdk.Reader(p, 225);
for (let k = c.frames - 1; k >= 0; k--) {
  const frame = c.bytes(k);
  const m = c.matrix(k);
  const scale = 4, quiet = 4, side = (m.size + 2 * quiet) * scale;
  const px = new Uint8Array(side * side).fill(0xff);
  for (let y = 0; y < m.size; y++)
    for (let x = 0; x < m.size; x++)
      if (m.modules[y * m.size + x])
        for (let dy = 0; dy < scale; dy++)
          px.fill(0, ((y + quiet) * scale + dy) * side + (x + quiet) * scale,
            ((y + quiet) * scale + dy) * side + (x + quiet) * scale + scale);
  check(same(sdk.decodeQr(px, side, side, 8), frame), `frame ${k} decodes`);
  check(reader.take(frame).whole === (k === 0), `frame ${k} taken`);
}
check(same(reader.collect(), single), "the reader reassembles the request");
check(reader.received() === (c.bare ? 0n : (1n << BigInt(c.frames)) - 1n), "the reader says every frame is in");
check(c.svg(0, 4).startsWith("<svg"), "an SVG");

// The reply checked and finished, with every submit body.
const rep = v("single.reply.abandon12");
const ck = sdk.readReply(single, rep, p);
check(ck.signatures === 2 && ck.present === undefined && ck.complete, "the reply checked");
const f = sdk.finalizeReply(single, rep, false, rates, p);
check(f.id.length === 64 && f.fee === s.fee, "the reply finished");
check(f.submitJson.includes(`"mass":${f.storageMass}`), "the JSON request commits the mass");
check(f.restJson.includes('"amount":400000000') && !f.restJson.includes('"mass"'), "the REST body");
check(f.submitBorsh.length > 0, "the Borsh request");
throws(() => sdk.readReply(v("sweep.request"), rep, p), "NotTheRequest");
throws(() => sdk.finalizeReply(v("sweep.request"), rep, false, rates, p), "NotTheRequest");

// As a bundle, its coins with their entries: the vector, and its reply
// finishes to the KSPT's transaction. A coin without its entry is refused.
const entered = (n, amount) =>
  sdk.Coin.withEntry(n.toString(16).padStart(2, "0").repeat(32), n, amount, 90000000n + BigInt(n), false);
check(entered(1, KAS).blockDaaScore === 90000001n && entered(1, KAS).isCoinbase === false, "a coin's entry");
check(coin(1, KAS).blockDaaScore === undefined, "a coin without one");
const bb = new sdk.RequestBuilder();
bb.spendAccount(a, 0, 0, entered(1, 3n * KAS));
bb.spendAccount(a, 1, 3, entered(2, 2n * KAS));
bb.payScript(s.outputs[0].script, 4n * KAS);
bb.changeToAccount(a, 1, 4);
const rb = bb.buildBundle(100n, rates, p);
check(same(rb.bytes, v("single.bundle")), "the builder builds the bundle vector");
check(rb.fee === r.fee && rb.change === r.change, "the bundle's fee and change");
const brep = v("single.bundle.reply.abandon12");
check(sdk.readBundle(rb.bytes, brep, p).complete, "the bundle reply checked");
check(sdk.finalizeBundle(rb.bytes, brep, false, rates, p).id === f.id, "the KSPT's transaction");
throws(() => b.buildBundle(100n, rates, p), "NoEntry { coin: 0 }");

// And as the WASM SDK's safe JSON: the vector. Signed by a wallet, it
// finishes to the KSPT's transaction; unsigned, it is refused.
const rs = bb.buildSafeJson(100n, rates, p);
check(same(rs.bytes, v("single.safe.json")), "the builder writes the safe JSON vector");
check(rs.fee === r.fee && rs.change === r.change, "the safe JSON's fee and change");
check(JSON.parse(rs.text).inputs[0].utxo.blockDaaScore === "90000001", "a decimal string");
const signedJson = new TextDecoder().decode(v("single.safe.signed.json"));
check(sdk.finalizeSafeJson(rs.text, signedJson, false, rates, p).id === f.id, "the KSPT's transaction");
throws(() => sdk.finalizeSafeJson(rs.text, rs.text, false, rates, p), "Unsigned { input: 0 }");

// A multisig: one reply, then two merged and finished.
const multi = v("multisig.request");
const [first, second] = [v("multisig.reply.abandon12"), v("multisig.reply.zoo12")];
const mc = sdk.readReply(multi, first, p);
check(mc.present === 1 && mc.required === 2 && !mc.complete, "one cosigner of two");
const merged = sdk.mergeReplies(multi, [first, second], p);
check(sdk.readReply(multi, merged, p).complete, "merged complete");
const fm = sdk.finalizeReply(multi, merged, false, rates, p);
check(fm.unlocks.length === 1 && fm.unlocks[0].length > 2 * 132, "two signatures and the redeem");

// A wallet's bundle with a group hint: prepared as the vector, two
// replies merged.
const g = sdk.Group.fromDescriptor(
  "multi_hd45(2,kpub2JKepGqGb3usUsEfD7JgwbFZav8Nu2z4dBZQ42hg8JUGnCbLUb9phbpZW2TQuk2DmayefGMiVzCK7EL9hPbr2K2vVzSk8SpuUwwqTLq8y14," +
    "kpub2JG8myov28wfetFRquaJtuTJpL3jhYnBhu2V6ZuwHnDqPBAoyqgJKkQiba4wLfU9JcsNBBoBTm7zPtk1Nv4Nn36tUkoZWGUXjWn1aJCajdW," +
    "kpub2HgQUMVzkWe8YCDJDEg5zdMAiKnFE3inHgrv7VRUCxKanfXpGnPpSut8MQUHYBcSFKxDhNJKCFJTy6BSdUhXKd1VbrFdFRrJ2thq3ZJfPUU)",
);
check(g.required === 2 && g.total === 3, "a 2-of-3");
const hints = new sdk.Hints();
hints.group(0, g, 0, 0, 0, []);
const bench = new Uint8Array(readFileSync(join(vectors, "../v107/site/pskb_multisig.bin")));
const prepared = sdk.prepareBundle(bench, hints, p);
check(same(prepared.bytes, v("pskb_multisig.request")), "prepared as the vector");
const [bfirst, bsecond] = [v("pskb_multisig.reply.abandon12"), v("pskb_multisig.reply.zoo12")];
check(!sdk.readBundle(prepared.bytes, bfirst, p).complete, "one bundle reply");
const bmerged = sdk.mergeBundles(prepared.bytes, [bfirst, bsecond], p);
check(sdk.readBundle(prepared.bytes, bmerged, p).complete, "bundles merged");
sdk.finalizeBundle(prepared.bytes, bmerged, false, rates, p);

// Signed copies with no request, KSPT and bundle: read, merged (a cosigner
// in two copies kept once) and finished to the request's transaction.
const kfirst = v("multisig.reply.abandon12");
check(!sdk.readSignedReply(kfirst, p).complete, "one signed copy");
const kmerged = sdk.mergeSignedReplies([kfirst, v("multisig.reply.zoo12")], p);
check(same(sdk.mergeSignedReplies([kmerged, kfirst], p), kmerged), "a cosigner held once");
check(
  sdk.finalizeSignedReply(kmerged, false, rates, p).id ===
    sdk.finalizeReply(v("multisig.request"), kmerged, false, rates, p).id,
  "the request's transaction"
);
throws(() => sdk.mergeSignedReplies([kfirst, v("single.reply.abandon12")], p), "NotTheRequest");
const bsigned = sdk.mergeSignedBundles([bfirst, bsecond, bfirst], p);
check(sdk.readSignedBundle(bsigned, p).complete, "signed bundles merged");
check(
  sdk.finalizeSignedBundle(bsigned, false, rates, p).id ===
    sdk.finalizeBundle(prepared.bytes, bmerged, false, rates, p).id,
  "the bundle's transaction"
);
check(sdk.bundleSummary(bsigned, p).outputs.length > 0, "a bundle summed up");

// A signed record.
const record = v("message.record");
const ver = sdk.verifyMessage(record);
check(ver.record.text === "kassigner.org login", "a signed record");
sdk.verifyMessageAgainst(record, "kassigner.org login", ver.record.address);
check(sdk.messageCodes("hello, unit", p).bare, "a text's codes");
check(sdk.readImport(record).kind === "signedMessage", "a record imported");

// A Time-Locked Savings card: its backup line read and written again, the
// card made again, the owner's key found. Its claim is the vectors' KSPT
// and bundle, its replies finish to the vectors' transactions; the safe
// JSON and impossible dates and times are refused.
const line = new TextDecoder().decode(v("savings.backup"));
const card = sdk.Card.fromBackup(line);
check(card.backup() === line, "the backup line written again");
check(card.unlockMs === 1798761600000n, "the moment it unlocks");
check(card.unlockDay === 1 && card.unlockMonth === 1 && card.unlockYear === 2027, "its day");
check(card.unlockHour === 0 && card.unlockMinute === 0, "its time of day");
check(card.owner() === receive0 && card.address().startsWith("kaspa:p"), "its owner and address");
check(sdk.Card.savings(card.owner(), card.recovery(), 1, 1, 2027, 0, 0).backup() === line, "made again");
const eve = sdk.Card.savings(card.owner(), undefined, 31, 12, 2026, 23, 59);
check(eve.unlockHour === 23 && eve.unlockMinute === 59, "a time of day");
check(eve.unlockMs === card.unlockMs - 60000n, "a minute before");
check(eve.backup().includes(",31/12/2026 23:59,"), "its line, to the minute");
const signer = card.signer(a, 20);
check(signer.index === 0 && !signer.recovers, "the owner's key found");
const to = sdk.summary(v("savings.request"), p).outputs[0].address;
const cb = new sdk.RequestBuilder();
cb.lockUntil(card.unlockMs);
cb.spendCardAs(card, entered(1, 5n * KAS), a, 0);
cb.spendCard(card, entered(2, 3n * KAS));
cb.sweepTo(to);
const claim = cb.build(100n, rates, p);
check(same(claim.bytes, v("savings.request")), "the claim, the vector's KSPT");
const claimBundle = cb.buildBundle(100n, rates, p);
check(same(claimBundle.bytes, v("savings.bundle")), "the claim, the vector's bundle");
for (const [seed, entry] of [["abandon12", "claim"], ["zoo12", "recover"]]) {
  const fk = sdk.finalizeReply(claim.bytes, v(`savings.reply.${seed}`), false, rates, p);
  const fb = sdk.finalizeBundle(claimBundle.bytes, v(`savings.bundle.reply.${seed}`), false, rates, p);
  const signed = JSON.parse(new TextDecoder().decode(v(`savings.${entry}.signed.json`)));
  check(fk.id === signed.id && fb.id === fk.id, `the ${entry} finished as the SDK finished it`);
}
throws(() => cb.buildSafeJson(100n, rates, p), "CardInSafeJson { coin: 0 }");
throws(() => sdk.Card.savings(card.owner(), undefined, 29, 2, 2027, 0, 0), "Date");
throws(() => sdk.Card.savings(card.owner(), undefined, 1, 1, 2027, 24, 0), "Date");
throws(() => sdk.Card.savings(card.owner(), undefined, 1, 1, 2027, 0, 60), "Date");

// Covenants, as the vectors: an output starts one or continues a coin's,
// named by the coin whose input authorizes it; one ends only on the
// request's word; a bundle carries no bound output.
const COVENANT = "5a".repeat(32);
const covenantScript = new Uint8Array([0xaa, 0x20, ...new Array(32).fill(0x77), 0x87]);
const covenantBuilder = (bound, outputs) => {
  const cv = new sdk.RequestBuilder();
  for (const n of [1, 2]) {
    const c = sdk.Coin.withEntry(n.toString(16).padStart(2, "0").repeat(32), n, 1000n * KAS, 0n, false);
    cv.spendAccount(a, 0, n, n === 1 && bound !== undefined ? c.boundTo(bound) : c);
  }
  for (let k = 0; k < outputs; k++) cv.payScript(covenantScript, 100n * KAS);
  cv.changeToAccount(a, 1, 0);
  return cv;
};
const start = covenantBuilder(undefined, 2);
start.startCovenant(0, 0);
start.startCovenant(1, 0);
const started = start.build(100n, rates, p);
check(same(started.bytes, v("covenant.start.request")), "a covenant started, the vector's KSPT");
const cs = sdk.summary(started.bytes, p);
const made = cs.outputs[0].covenantId;
check(cs.version === 1 && made !== undefined && made.length === 64, "version 1, the new covenant's id");
check(
  cs.outputs[1].covenantId === made &&
    cs.outputs[0].authorizingInput === 0 &&
    cs.outputs[1].authorizingInput === 0 &&
    cs.outputs[2].covenantId === undefined &&
    cs.outputs[2].authorizingInput === undefined,
  "both outputs of the one covenant, the change not bound",
);
check(sdk.summary(single, p).version === 0 && s.outputs[0].covenantId === undefined, "a plain send");
const fc = sdk.finalizeReply(started.bytes, v("covenant.start.reply.abandon12"), false, rates, p);
check(fc.fee === started.fee, "the fee the request found");
check(
  fc.submitJson.split('"computeBudget":10').length - 1 === 2 && fc.submitJson.includes('"sigOpCount":0'),
  "each input's compute budget",
);
check(start.buildSafeJson(100n, rates, p).text.includes('"version":1'), "the safe JSON, version 1");
throws(() => start.buildBundle(100n, rates, p), "CovenantInBundle");

const ends = covenantBuilder(COVENANT, 1);
throws(() => ends.build(100n, rates, p), "CovenantBound { coin: 0 }");
ends.endCovenants();
check(sdk.summary(ends.build(100n, rates, p).bytes, p).version === 0, "ended on the request's word");

const goOn = covenantBuilder(COVENANT, 1);
goOn.continueCovenant(0, 0);
const continued = goOn.build(100n, rates, p);
check(same(continued.bytes, v("covenant.continue.request")), "a covenant continued, the vector's KSPT");
const cc = sdk.summary(continued.bytes, p).outputs[0];
check(cc.covenantId === COVENANT && cc.authorizingInput === 0, "under its coin's id");
throws(() => goOn.startCovenant(1, 0), "BadBinding { output: 1 }");
goOn.continueCovenant(0, 1);
throws(() => goOn.build(100n, rates, p), "BadBinding { output: 0 }");

// A refusal, by the SDK's name.
throws(() => new sdk.RequestBuilder().build(100n, rates, p), "Empty");

// ── Numbers from JavaScript ──────────────────────────────────────────────────

// A `u32` takes a whole `Number` in range and a `u64` a `BigInt` in range.
// Anything else is refused by the argument's name: none of these turns into
// another number.
const NOT_U32 = [undefined, null, NaN, Infinity, 1.5, -1, 2 ** 32, 2 ** 32 + 5, "3", "x", "", true, {}, [4], 5n];
const NOT_U64 = [undefined, null, 5, 1.5, "5", true, {}, -1n, 2n ** 64n, 2n ** 64n + KAS];
const badNumber = (argument, values, f) => {
  for (const value of values) throws(() => f(value), `BadNumber { argument: "${argument}" }`);
};
const id = "01".repeat(32);
const kcc3 = sdk.Kcc3Address.read("kaspa:pq02dzckvs0g6hhl9s9c484fv0wsd93sltwct9symfad4yw062w5y4v4mtlxa");
badNumber("chain", NOT_U32, (x) => a.address(x, 0));
badNumber("index", NOT_U32, (x) => a.address(0, x));
badNumber("index", NOT_U32, (x) => new sdk.Coin(id, x, KAS));
badNumber("amount", NOT_U64, (x) => new sdk.Coin(id, 0, x));
badNumber("block_daa_score", NOT_U64, (x) => sdk.Coin.withEntry(id, 0, KAS, x, false));
badNumber("daa_score", NOT_U64, (x) => entered(1, KAS).spendableAt(x));
badNumber("minute", NOT_U32, (x) => sdk.Card.savings(receive0, undefined, 1, 1, 2030, 12, x));
badNumber("depth", NOT_U32, (x) => card.signer(a, x));
badNumber("slot", NOT_U32, (x) => new sdk.Reader(p, x));
badNumber("index", NOT_U32, (x) => c.bytes(x));
badNumber("module", NOT_U32, (x) => c.svg(0, x));
badNumber("module", NOT_U32, (x) => c.matrix(0).svg(x));
badNumber("width", NOT_U32, (x) => sdk.decodeQr(new Uint8Array(100), x, 10, 8));
badNumber("input", NOT_U32, (x) => new sdk.Hints().account(x, a, 0, 0, undefined));
badNumber("id", NOT_U32, (x) => new sdk.Node("json").getServerInfo(x));

// On a builder a refused call changes nothing: it builds the same bytes. A
// number left out of `spendKcc3` is left out, and any other is checked.
const kept = () => {
  const k = new sdk.RequestBuilder();
  // A block's reward: a DAA score that stayed behind would refuse it.
  k.spendAccount(a, 0, 0, sdk.Coin.withEntry(id, 1, 9n * KAS, 90000001n, true));
  k.pay(receive0, KAS);
  k.changeToAccount(a, 1, 4);
  return k;
};
const keptBytes = kept().build(100n, rates, p).bytes;
const one = entered(3, KAS);
const given = NOT_U32.filter((x) => x !== undefined && x !== null);
for (const [argument, values, call] of [
  ["index", NOT_U32, (k, x) => k.spendAccount(a, 0, x, one)],
  ["cosigner", NOT_U32, (k, x) => k.spendGroup(g, x, 0, 0, one)],
  ["index", NOT_U32, (k, x) => k.spendGroupOneOfOne(g, 0, 0, x, one)],
  ["chain", given, (k, x) => k.spendKcc3(kcc3, one, x, 0)],
  ["index", given, (k, x) => k.spendKcc3(kcc3, one, 0, x)],
  ["index", NOT_U32, (k, x) => k.spendCardAs(card, one, a, x)],
  ["amount", NOT_U64, (k, x) => k.pay(receive0, x)],
  ["amount", NOT_U64, (k, x) => k.payScript(a.script(0, 0), x)],
  ["index", NOT_U32, (k, x) => k.payAccount(a, x, KAS)],
  ["output", NOT_U32, (k, x) => k.continueCovenant(x, 0)],
  ["coin", NOT_U32, (k, x) => k.startCovenant(0, x)],
  ["index", NOT_U32, (k, x) => k.changeToAccount(a, 1, x)],
  ["chain", NOT_U32, (k, x) => k.changeToGroup(g, 0, x, 0)],
  ["index", NOT_U32, (k, x) => k.sweepToAccount(a, 1, x)],
  ["cosigner", NOT_U32, (k, x) => k.sweepToGroup(g, x, 0, 0)],
  ["daa_score", NOT_U64, (k, x) => k.atDaaScore(x)],
  ["lock_time", NOT_U64, (k, x) => k.lockUntil(x)],
  ["fee_rate", NOT_U64, (k, x) => k.build(x, rates, p)],
  ["fee_rate", NOT_U64, (k, x) => k.buildBundle(x, rates, p)],
  ["fee_rate", NOT_U64, (k, x) => k.buildSafeJson(x, rates, p)],
]) {
  const k = kept();
  badNumber(argument, values, (x) => call(k, x));
  check(same(k.build(100n, rates, p).bytes, keptBytes), `the builder as it was after a refused ${argument}`);
}

// The largest of each type goes through whole, as do zero and the largest
// index an address has.
const U32_MAX = 2 ** 32 - 1, U64_MAX = 2n ** 64n - 1n;
const most = sdk.Coin.withEntry(id, U32_MAX, U64_MAX, U64_MAX, true);
check(most.index === U32_MAX && most.amount === U64_MAX && most.blockDaaScore === U64_MAX, "the largest numbers");
check(new sdk.Coin(id, 0, 0n).amount === 0n && a.address(0, -0) === receive0, "zero");
check(a.address(0, 2 ** 31 - 1).startsWith("kaspa:q"), "the last index with an address");
throws(() => a.address(0, U32_MAX), "Derivation(HardenedFromPublic)");
const latest = kept();
latest.lockUntil(U64_MAX);
check(sdk.summary(latest.build(100n, rates, p).bytes, p).lockTime === U64_MAX, "the largest lock time");

// A module outside the code is light, at any whole number.
const m0 = c.matrix(0);
check(m0.dark(0, 0) && m0.dark(m0.size - 1, 0), "the corners of a code are dark");
for (const far of [m0.size, 255, 256, 256 + m0.size - 1, 2 ** 32, 2 ** 60, -1, -256])
  check(!m0.dark(far, 0) && !m0.dark(0, far), `light at ${far}`);
badNumber("x", [undefined, null, NaN, Infinity, 0.5, "0", 0n], (x) => m0.dark(x, 0));
badNumber("y", [undefined, null, NaN, Infinity, 0.5, "0", 0n], (y) => m0.dark(0, y));

// ── What the wrappers pass on, held to values they do not make ───────────────

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const text = (bytes) => new TextDecoder().decode(bytes);

// A reply to another request is refused by every function that takes both.
const other = v("pskb_multisig.request");
throws(() => sdk.readBundle(other, brep, p), "NotTheRequest");
throws(() => sdk.finalizeBundle(other, brep, false, rates, p), "NotTheRequest");
throws(() => sdk.mergeBundles(other, [brep], p), "Check(BadSignature { input: 0 })");
throws(() => sdk.mergeReplies(v("sweep.request"), [rep], p), "NotTheRequest");
throws(() => sdk.finalizeSafeJson(text(v("multisig.safe.json")), signedJson, false, rates, p), "NotTheRequest");

// A signed message is held to the text and the address asked for, and its
// parts are the record's.
const signedBy = "kaspa:qqd6e65yefepe9wk0m9vuxdufxd80sphy67gwwd0vdaumzdt4tc9s3qt0lqeh";
throws(() => sdk.verifyMessageAgainst(record, "kassigner.org logout", signedBy), "OtherText");
throws(() => sdk.verifyMessageAgainst(record, "kassigner.org login", a.address(0, 1)), "OtherAddress");
check(ver.record.address === signedBy, "the address that signed");
check(ver.record.signature === text(record).split("\n")[4], "its signature");
check(ver.key === "1bacea84ca721c95d67ecace19bc499a77c03726bc8739af637bcd89abaaf058", "its key");
const heard = sdk.readImport(record).signedMessage;
check(heard.text === "kassigner.org login" && heard.address === signedBy, "an imported record's parts");

// A group's places, cosigner, chain and index three different numbers, as
// rusty-kaspa's own wallet makes their addresses.
const groups = JSON.parse(readFileSync(join(vectors, "multisig", "groups.json"), "utf8"));
const trio = groups.groups.find((x) => x.required === 2 && x.members.length === 3);
const place = (cosigner, chain, index) =>
  trio.wallets.find((x) => x.cosigner_index === cosigner)[chain === 0 ? "receive" : "change"][index];
const t = sdk.Group.fromDescriptor(`multi_hd45(2,${trio.stored_order_kpub.join(",")})`);
const REDEEM =
  "52207e9755880bc1a629ecb05cd64ce2eb1c979527329084ab06bdb7c0011ed04af6" +
  "207293a97b1ba04ca6723d3bdc6b49e22bb1b022eac3645c21228331831ffa0148" +
  "20744b63efec399259e620f61eca757b8ae4379e599aa14be32a5c21504d50a65353ae";
check(t.address(2, 0, 1) === place(2, 0, 1) && t.address(0, 1, 2) === place(0, 1, 2), "a group's addresses");
check(same(t.script(2, 0, 1), sdk.scriptOfAddress(place(2, 0, 1))), "its script");
check(hex(t.redeem(2, 0, 1)) === REDEEM, "its redeem script");
check(t.required === 2 && t.total === 3 && !t.paysAKey, "its threshold");
const paid = (request, k) => sdk.summary(request.bytes, p).outputs[k].address;
const tb = new sdk.RequestBuilder();
tb.spendGroup(t, 2, 0, 1, entered(1, 5n * KAS));
tb.pay(receive0, KAS);
tb.changeToGroup(t, 0, 1, 2);
const tr = tb.build(100n, rates, p);
check(hex(tr.bytes).includes(REDEEM), "a group's coin, by its place");
check(paid(tr, 1) === place(0, 1, 2), "the change to its place");
check(tr.fee === 100n * tr.mass && tr.mass !== tr.fee, "the mass the fee is over");
const ts = new sdk.RequestBuilder();
ts.spendAccount(a, 1, 7, entered(1, 5n * KAS));
ts.sweepToGroup(t, 2, 0, 1);
check(paid(ts.build(100n, rates, p), 0) === place(2, 0, 1), "a sweep to its place");

// A group of one key, and the 1-of-1 address older releases gave its places.
const single1 = sdk.Group.fromDescriptor(`multi_hd45(1,${groups.account_kpubs[0]})`);
const older = groups.one_of_one_script_addresses.find((x) => x.mnemonic === 0).change[2];
check(single1.paysAKey && single1.oneOfOneAddress(0, 1, 2) === older, "a 1-of-1 address");
const ob = new sdk.RequestBuilder();
ob.spendGroupOneOfOne(single1, 0, 1, 2, entered(1, 5n * KAS));
ob.sweepTo(receive0);
check(hex(ob.build(100n, rates, p).bytes).includes(hex(sdk.scriptOfAddress(older))), "a 1-of-1 coin, by its place");

// An account's places: change 4, which the single request pays.
check(a.address(1, 4) === s.outputs[1].address, "an account's address");
check(hex(a.script(1, 4)) === `20${a.publicKey(1, 4)}ac`, "its key");
// A `22'` coin's hint: its record, the input, the chain and the index.
const kb = new sdk.RequestBuilder();
kb.spendKcc3(kcc3, entered(1, 5n * KAS), 1, 7);
kb.sweepTo(receive0);
const placed = kb.build(100n, rates, p).bytes;
const RECORD = 10; // the hint's bytes, the request's last
check(hex(placed).endsWith("46000100000007000000"), "a 22' coin's place");
for (const none of [undefined, null]) {
  const nb = new sdk.RequestBuilder();
  nb.spendKcc3(kcc3, entered(1, 5n * KAS), none, none);
  nb.sweepTo(receive0);
  check(same(nb.build(100n, rates, p).bytes, placed.slice(0, -RECORD)), "a 22' coin with no place");
}
throws(() => new sdk.RequestBuilder().spendKcc3(kcc3, one, undefined, 7), "a hint is a chain and an index");

// The hints of a bundle: each key's path, with its seed's fingerprint.
const hinted = (request, hint) => {
  const h = new sdk.Hints();
  hint(h);
  const made = sdk.prepareBundle(request.bytes, h, p);
  check(made.inputs === 1 && made.text === text(made.bytes), "one input, and its text");
  return [made.signatures, Buffer.from(made.text.slice(4), "hex").toString()];
};
const path = (print, at) => `"keyFingerprint":"${print}","derivationPath":"${at}"`;
const [needs, group] = hinted(tb.buildBundle(100n, rates, p), (h) => h.group(0, t, 2, 0, 1, ["01020304", "", "0a0b0c0d"]));
check(needs === 2, "two signatures of three keys");
for (const print of ["01020304", "00000000", "0a0b0c0d"])
  check(group.includes(path(print, "m/45'/111111'/0'/2/0/1")), `a group's hint, ${print}`);
const [, alone] = hinted(ts.buildBundle(100n, rates, p), (h) => h.account(0, a, 1, 7, "0a0b0c0d"));
check(alone.includes(path("0a0b0c0d", "m/44'/111111'/0'/1/7")), "an account's hint");
// A refused hint is not kept: the bundle is the one with the good hint alone.
const [, still] = hinted(ts.buildBundle(100n, rates, p), (h) => {
  h.account(0, a, 1, 7, "0a0b0c0d");
  badNumber("index", NOT_U32, (x) => h.account(0, a, 1, x, "01020304"));
  badNumber("cosigner", NOT_U32, (x) => h.group(0, t, x, 0, 1, []));
});
check(still === alone, "the hints as they were after a refused one");

// Every way to finish says whether the node may hold an orphan.
const complete = [
  ["finalizeReply", (o) => sdk.finalizeReply(single, rep, o, rates, p)],
  ["finalizeSignedReply", (o) => sdk.finalizeSignedReply(rep, o, rates, p)],
  ["finalizeSafeJson", (o) => sdk.finalizeSafeJson(rs.text, signedJson, o, rates, p)],
  ["finalizeBundle", (o) => sdk.finalizeBundle(rb.bytes, brep, o, rates, p)],
  ["finalizeSignedBundle", (o) => sdk.finalizeSignedBundle(brep, o, rates, p)],
];
for (const [name, finish] of complete)
  for (const orphan of [true, false])
    check(finish(orphan).submitJson.includes(`"allowOrphan":${orphan}`), `${name}, an orphan ${orphan}`);

// The fields of a summary and of a finished transaction.
check(s.totalOut === s.outputs[0].value + s.outputs[1].value && s.fee === s.totalIn - s.totalOut, "the sums");
check(s.outpoints.join() === `${"01".repeat(32)}:1,${"02".repeat(32)}:2`, "the coins spent");
check(s.signatures === 0 && sdk.summary(rep, p).signatures === 2, "the signatures carried");
check(sdk.bundleSummary(brep, p).signatures === 2 && sdk.bundleSummary(brep, p).fee === s.fee, "and a bundle's");
check(f.computeMass === 3154n && f.storageMass === 4212n, "the masses");

// What an import gives, by its kind.
const imported = (from) => sdk.readImport(new TextEncoder().encode(from));
const cosigner = imported(`[73c5da0a/45'/111111'/0']${groups.account_kpubs[0]}`);
check(cosigner.kind === "cosigner" && cosigner.fingerprint === "73c5da0a", "a cosigner's fingerprint");
check(cosigner.account.address(0, 1) === sdk.Account.fromKpub(groups.account_kpubs[0]).address(0, 1), "its key");
const text1 = `multi_hd45(2,${trio.stored_order_kpub.join(",")})`;
const described = imported(`# a group\n${text1}\n`);
check(described.kind === "descriptor" && described.descriptor === text1, "a descriptor's line");
check(described.group.address(2, 0, 1) === place(2, 0, 1), "its group");
const met = imported(kcc3.text);
check(met.kind === "kcc3Address" && met.kcc3Address.text === kcc3.text, "a 22' address");
check(
  [cosigner.group, cosigner.descriptor, described.account, described.fingerprint, met.account, met.signedMessage]
    .every((x) => x === undefined),
  "nothing of another kind",
);

// ── A node ───────────────────────────────────────────────────────────────────

const n = (name) => vector("node", name);
const addresses = new TextDecoder()
  .decode(n("utxos.request.json"))
  .match(/kaspa[a-z]*:[a-z0-9]+/g);
check(addresses.length === 5, "the five addresses");
const borsh = new sdk.Node("borsh");
const json = new sdk.Node("json");
check(borsh.defaultPort() === 17110 && json.defaultPort() === 18110, "ports");
throws(() => new sdk.Node("grpc"), "no wRPC encoding");

// Requests: bytes for Borsh, text for JSON, each the vector.
for (const [node, ext, as] of [[borsh, "borsh", (x) => x], [json, "json", text]]) {
  const want = (name) => as(n(`${name}.request.${ext}`));
  const eq = (got, w) => (typeof w === "string" ? got === w : got instanceof Uint8Array && same(got, w));
  check(eq(node.getServerInfo(7), want("server_info")), `getServerInfo, ${ext}`);
  check(eq(node.getFeeEstimate(7), want("fee_estimate")), `getFeeEstimate, ${ext}`);
  check(eq(node.getUtxosByAddresses(7, addresses), want("utxos")), `getUtxosByAddresses, ${ext}`);
  check(eq(node.submitTransaction(7, f), as(n(`single.submit.request.${ext}`))), `submitTransaction, ${ext}`);
  throws(() => node.getUtxosByAddresses(7, [addresses[0], "kaspa:nope"]), "Address { index: 1");
}

// Replies, from every form a WebSocket hands over.
const forms = (bytes, isText) =>
  isText ? [text(bytes), bytes] : [bytes, bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length)];
for (const [node, ext] of [[borsh, "borsh"], [json, "json"]]) {
  for (const m of forms(n(`utxos.reply.${ext}`), ext === "json")) {
    const ans = node.read(m);
    check(ans.id === 7 && ans.kind === "reply" && ans.call === "getUtxosByAddresses", `utxos, ${ext}`);
    const u = ans.utxos;
    check(u.length === 6 && u[1].amount === 18446744073709551615n, "a u64 of sompi, exact");
    check(u[0].address === addresses[0] && u[5].address === undefined, "the addresses");
    check(u[1].covenantId === "c0".repeat(32) && u[2].isCoinbase, "a covenant, a coinbase");
    const cn = u[0].coin();
    check(cn.txId === "01".repeat(32) && cn.index === 1 && cn.amount === 123456789n, "a coin");
    check(ans.serverInfo === undefined && ans.error === undefined, "nothing else");
  }
  const info = node.read(n(`server_info.reply.${ext}`)).serverInfo;
  check(info.network === "mainnet" && info.rpcApiVersion === 1 && info.hasUtxoIndex && !info.isSynced, `info, ${ext}`);
  check(info.virtualDaaScore === 475165565n && info.serverVersion === "2.3.0", "the score, the version");
  const fe = node.read(n(`fee_estimate.reply.${ext}`)).feeEstimate;
  check(fe.priority.feerate === 1.0000001 && fe.priority.feeRate === 2n, `fees, ${ext}`);
  check(fe.normal.length === 2 && fe.low[0].estimatedSeconds === 60, "the buckets");
  check(node.read(n(`submit.reply.${ext}`)).transactionId === "ab".repeat(32), `submitted, ${ext}`);
  const refused = node.read(n(`submit.error.${ext}`));
  check(refused.kind === "error" && refused.error.includes("is an orphan where orphan is disallowed"), `refused, ${ext}`);
}
// Every field of a coin, of the node's state and of its fee rates; where the
// vectors hold the same number in two of them, one is changed first.
const told = (name, from, to) => {
  const reply = text(n(name));
  check(reply.includes(from), `${name} has ${from}`);
  return json.read(reply.replace(from, to));
};
const [u0, u1, u2] = told("utxos.reply.json", '"scriptPublicKey":"00002121', '"scriptPublicKey":"00012121').utxos;
check(u0.transactionId === "01".repeat(32) && u0.index === 1 && u0.amount === 123456789n, "the coin");
check(u0.scriptVersion === 1 && u1.scriptVersion === 0, "its script's version");
check(hex(u0.script) === "21".repeat(34) && hex(u1.script) === "22".repeat(34), "its script");
check(u0.blockDaaScore === 1001n && u1.blockDaaScore === 1002n && u2.blockDaaScore === 1003n, "its score");
check(!u0.isCoinbase && !u1.isCoinbase && u2.isCoinbase, "a coinbase's");
check(u0.covenantId === undefined && u1.covenantId === "c0".repeat(32), "its covenant");
const spent = u2.coin();
check(spent.blockDaaScore === 1003n && spent.isCoinbase && u1.coin().covenantId === "c0".repeat(32), "all in its coin");
const state = told("server_info.reply.json", '"rpcApiRevision":1', '"rpcApiRevision":9').serverInfo;
check(state.rpcApiVersion === 1 && state.rpcApiRevision === 9, "the version and its revision");
check(state.hasUtxoIndex && !state.isSynced && state.virtualDaaScore === 475165565n, "the node's state");
const rated = json.read(text(n("fee_estimate.reply.json"))).feeEstimate;
check(rated.priority.feerate === 1.0000001 && rated.priority.estimatedSeconds === 0.004, "a rate and its time");
check(rated.normal[1].estimatedSeconds === 12.25 && rated.normal[1].feeRate === 1n, "the next");

// A covenant's coins, in pages: the request as the vector, and the cursor of
// one answer the next request's.
for (const [node, ext, as] of [[borsh, "borsh", (x) => x], [json, "json", text]]) {
  const read = (name) => node.read(n(`${name}.${ext}`));
  const [from, to] = [1001n, 2n ** 64n - 1n];
  const covenants = ["c0".repeat(32), "c1".repeat(32)];
  const kept = [new Uint8Array(34).fill(0x21)];
  const want = as(n(`covenant_utxos.request.${ext}`));
  const eq = (got, w) => (typeof w === "string" ? got === w : got instanceof Uint8Array && same(got, w));
  const page = read("covenant_utxos.reply");
  check(page.call === "getUtxosByCovenantIds" && page.utxos.length === 6 && page.missingIndex === undefined, `a page, ${ext}`);
  check(eq(node.getUtxosByCovenantIds(7, covenants, kept, from, to, page.nextCursor, 250), want), `the next page, ${ext}`);
  const last = read("covenant_utxos_last.reply");
  check(last.utxos.length === 6 && last.nextCursor === undefined, `the last page, ${ext}`);
  const empty = read("covenant_utxos_empty.reply");
  check(empty.utxos.length === 0 && empty.error === undefined && empty.missingIndex === undefined, `an empty page, ${ext}`);
  check(empty.nextCursor === page.nextCursor, `more after it, ${ext}`);
  const lacks = read("covenant_utxos_no_index.error");
  check(lacks.kind === "error" && lacks.missingIndex === "covenant" && lacks.utxos === undefined, `no covenant index, ${ext}`);
  check(read("covenant_utxos_no_utxoindex.error").missingIndex === "utxo", `no UTXO index, ${ext}`);
  check(read("submit.error").missingIndex === undefined, `another error, ${ext}`);
  // Options left out, by a shorter call, `undefined` or `null`.
  const first = node.getUtxosByCovenantIds(7, covenants, []);
  for (const none of [undefined, null])
    check(eq(node.getUtxosByCovenantIds(7, covenants, [], none, none, none, none), first), `options left out, ${ext}`);
  throws(() => node.getUtxosByCovenantIds(7, covenants, [], from, to, "{}"), "Malformed { at: ");
  throws(() => node.getUtxosByCovenantIds(7, covenants, [], from, to, undefined, 5001), "TooLong");
  throws(() => node.getUtxosByCovenantIds(7, ["c0"], []), "expected 32 bytes of hex");
}

throws(() => borsh.read(n("utxos.reply.json")), "Malformed { at: ");

console.log("kassigner_sdk", sdk.version(), "through JavaScript: the round holds");
