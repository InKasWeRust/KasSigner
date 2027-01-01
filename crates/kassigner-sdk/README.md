<!--
// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
-->

# KasSigner SDK

Everything a wallet needs to use a KasSigner unit as its signer. The wallet
stays watch-only: the SDK holds no seed, and cannot reach the one crate that
does. A test checks it.

## The round trip

A unit is air-gapped. Everything it knows arrives as data it reads, and
everything it says leaves as data it shows. A wallet does five things:

1. **Import** what the unit hands over: a kpub, a cosigner's file, a multisig
   descriptor, a `22'` address, a signed message.
2. **Watch** the addresses and scripts that follow from it.
3. **Request** a signature on a transaction. The request is checked against
   the unit's own rules first, so nearly every refusal shows in the wallet,
   not on the unit ([the exceptions](#good-to-know)).
4. **Transport** the request in the unit's frames, and put the reply back
   together from the frames the unit shows.
5. **Finish**: signatures checked, cosigners' replies merged, the transaction
   ready to send.

The SDK also covers multisig, rusty-kaspa's PSKB bundles, messages to sign, and
Time-Locked Savings cards. It stores nothing: what to keep, and which node to
talk to, are the wallet's.

## Packages

| Crate | For | Build |
| --- | --- | --- |
| `kassigner-sdk` | Rust, `no_std`, no allocation: the caller's buffers | `cargo build -p kassigner-sdk` |
| `kassigner-sdk-host` | Rust with its standard library: owned values in and out | `cargo build -p kassigner-sdk-host` |
| `kassigner-sdk-wasm` | JavaScript and TypeScript, in the browser | `sh crates/kassigner-sdk-wasm/build.sh`, into `pkg/` |
| `kassigner-sdk-ffi` | Swift, Kotlin and Python, over a C ABI | `sh crates/kassigner-sdk-ffi/build.sh`, into `out/` |

The browser package comes in two builds. `build.sh` alone makes the full
one, into `pkg/`: everything in this README. `build.sh watch` makes a
watch-only one, into `pkg-watch/`: imports, addresses, coins, signed messages,
cards, codes and a node's reads, and nothing that builds, checks or sends a
transaction. The test tool at kassigner.org is built on the watch-only one.
The full tool, in its own repository, is built on the full one, for you to
build and run at your own risk.

Build from the repository root, once `fork.sh` has run
([CONTRIBUTING.md](../../CONTRIBUTING.md#set-up)). Each script lists what it
needs at its top, and prints the SHA-256 of what it built, to compare with
another build of the same commit. The bindings use
the same names in each language's own style: `readImport` in JavaScript,
`read_import` in Python.

Each release carries the browser package, ready to use, in
`kassigner-sdk-<version>-web.tar.gz`, and the Swift, Kotlin and Python bindings
in `kassigner-sdk-<version>-bindings.tar.gz`, both in the release's signed
`SHA256SUMS`. The bindings need a native library, which the archive does not
hold: build it for your target, from the same release, with
`crates/kassigner-sdk-ffi/build.sh`. Nothing of the SDK is on crates.io, npm or any other package
registry: a package under the KasSigner name anywhere else is not ours.

## A first round trip, in JavaScript

```js
import init, * as sdk from "./pkg/kassigner_sdk.js";
await init();

const profile = sdk.Profile.esp32s3(); // the bounds every unit shares
const rates = sdk.Rates.mainnet();

// 1. Import: the kpub the unit showed, as the text its code holds.
// `account` is undefined when what was read is not a kpub: check `kind`.
const account = sdk.readImport(new TextEncoder().encode(kpub)).account;
const receive0 = account.address(0, 0);

// 3. Request: a coin from your node, a payment, the change back home.
const b = new sdk.RequestBuilder();
b.spendAccount(account, 0, 0, new sdk.Coin(txId, 0, 300_000_000n));
b.pay(destination, 100_000_000n);
b.changeToAccount(account, 1, 0);
const request = b.build(100n, rates, profile); // sompi a gram: 100 is the minimum

// 4. Transport: show each frame in turn, for the unit's camera.
const codes = sdk.codes(request.bytes, "kspt", profile);
for (let k = 0; k < codes.frames; k++) show(codes.svg(k, 4), codes.periodMs);

// The unit reviews, signs, and shows its reply. Read it back:
const reader = new sdk.Reader(profile, 225); // 225: the bytes a frame carries, on every unit
for (const frame of framesFromYourCamera) if (reader.take(frame).whole) break;
const reply = reader.collect();

// 5. Finish: the reply checked against the request, ready to send.
const done = sdk.finalizeReply(request.bytes, reply, false, rates, profile);
// done.submitJson: a node's wRPC submitTransaction
// done.restJson:   kaspa-rest-server's POST /transactions
```

A failure throws an `Error` whose message is the SDK's name for it, such as
`Insufficient { have: 5, need: 7 }`.

## The coins of a covenant

A node of 2.3.0 or later, run with `--utxoindex` and `--covenant-index`, finds
the coins bound to a covenant. They come in pages:

```js
const node = new sdk.Node("borsh");
ws.binaryType = "arraybuffer"; // Borsh arrives as bytes
let sent; // the last cursor sent
const ask = (cursor) => {
  sent = cursor;
  ws.send(node.getUtxosByCovenantIds(1, [covenantId], [], undefined, undefined, cursor));
};
ask(); // the first page

const coins = new Map(); // a coin listed twice is kept once
ws.onmessage = (e) => {
  const answer = node.read(e.data);
  if (answer.id !== 1) return; // the answer to another call
  if (answer.missingIndex) return; // this node keeps no covenant index: use another
  if (answer.error) throw new Error(answer.error);
  for (const u of answer.utxos) coins.set(`${u.transactionId}:${u.index}`, u);
  if (answer.nextCursor === undefined) return; // that was the last page
  if (answer.nextCursor === sent) throw new Error("the node repeats a page");
  ask(answer.nextCursor);
};
```

- **`nextCursor` alone says whether there is more.** A page can be empty and
  have a next one. Hand the cursor back as it came, with everything else in the
  request the same.
- **The pages are not one snapshot.** A coin spent between two pages can be
  listed beside the one that replaced it. Scan again, with an empty `coins`,
  before you rely on the total.
- **No coins and no index are two answers.** With nothing to list, `utxos` is
  empty and there is no error. Without the index there is no `utxos`, and
  `missingIndex` is `covenant`, or `utxo` on a node that keeps neither.
  `getServerInfo` does not say whether a node has the covenant index.
- **An older node** does not know this call, and may close the connection
  instead of answering. `getServerInfo` gives its version: ask first.
- **At most 5,000 coins a page**, as a node gives by default. A longer answer is
  refused.

## Good to know

- **The unit's rules, not a copy of them.** Every format is read from the same
  crates the unit reads, and so is every rule the SDK checks, so the wallet and
  the unit cannot disagree on those. The unit has a few limits of its own that
  the SDK does not check, and refuses such a request after the scan:
  - more than 20 pages of review: 18 different savings cards in one spend, for
    example;
  - a bundle with too many coins (below);
  - in a bundle another wallet made, a payload, or a storage mass over a
    block's limit.
- **A bundle suits few coins.** With one payment and a change, at most 6 coins
  of a single-key account, or 4 of a 2-of-3 group whose cosigners each sign the
  request itself, 3 if one's signed bundle is passed to the next. Fewer with
  more outputs or a larger group. The unit answers with the whole bundle, and
  its screen has no room for a longer one. For more coins use the unit's own
  format, KSPT (`build`), which takes up to 32 when each cosigner signs the
  request itself.
- **Name a change address.** Without one, what is left over the payments is the
  fee.
- **One profile for every unit**, the P4 included.
- **Mainnet only**, like the units.
- **The node is yours.** `Node` writes a node's wRPC calls and reads its
  answers, in Borsh or JSON: unspent outputs, fee estimates, sending the
  transaction. Which node, and the connection to it, are the wallet's.
- **A covenant's coins come in pages**, from a node of 2.3.0 or later
  ([above](#the-coins-of-a-covenant)).
- **In JavaScript, read `answer.utxos` once** and keep it in a variable: each
  read copies the whole list.
- **In JavaScript, `Reader.take` and `codes` take bytes**, not text. A string is
  not refused, and nothing reads.
- **Test vectors.** `spec/vectors/v110/sdk/` holds requests and the firmware's
  signed replies, made on a computer; `spec/vectors/v110/node/` a node's
  messages. Test your integration against them, byte for byte.

## Moving from 1.1.3 to 1.1.4

What an app may have to change:

- **Every package but `kassigner-sdk`:** a payment and a sweep on one builder are
  refused, `PaymentAndSweep`. Before, the payment was left out without a word.
- **Every package:** an output script in none of Kaspa's standard forms is
  refused when the request is built, `NotStandard { output }`. Before, the unit
  or the node refused it.
- **JavaScript:** a number that does not fit is refused,
  `BadNumber { argument: "index" }`. A count or an index is a whole `Number` from
  0 to 4,294,967,295. An amount, a fee rate, a DAA score or a lock time is a
  `BigInt` from 0 to 18,446,744,073,709,551,615. A missing number, 1.5 or `"3"`
  used to pass as another number.
  - These could not throw before, and now can: `spendAccount`, `spendGroup`,
    `spendGroupOneOfOne`, `payScript`, `changeToAccount`, `changeToGroup`,
    `atDaaScore`, `lockUntil`, `Coin.spendableAt`, `Matrix.dark`, `Matrix.svg`
    and `new Reader`.
- **Rust:** a `match` that names every `Call`, `Params` or `RequestError` needs the
  new variant, an `Answer` written out whole needs `next_cursor` and
  `missing_index`, and `Call::ALL` has five calls. Rust code that calls the
  browser crate gets a `Result` from the functions listed above, and on `wasm32`
  its numbers are JavaScript's.
- **Swift and Kotlin:** a class of your own that implements `NodeProtocol` or
  `NodeInterface` needs `getUtxosByCovenantIds`.
- **Swift, Kotlin and Python:** build the native library again with the new
  bindings. They do not work with 1.1.3's.
- **If you ship the SDK's notices:** the browser package and the native library
  have a new `THIRD_PARTY_NOTICES`.

What behaves differently, with nothing to change in most apps:

- A summary has no address for an output under a script version other than 0.
- A short text to sign that begins with `KSPT` or `PSKB`, or looks like a v1.0.7
  frame, goes in one frame, so its `bare` is false.
- `Reader.take` says `notAReply` for an unrelated code under five bytes. Before,
  it gave the error `Frame(TooShort)`.
- The replies of a large group spend merge. Before, they could fail with
  `Merge(BufferTooSmall)`.
- `decodeQr` reads more large codes, refuses one damaged past what the QR
  standard repairs, and may find none in a picture with many.

## Licence

[MPL-2.0](LICENSE): any wallet can link the SDK, and changes to its own files
stay public. The browser package and the native library each ship with their
`LICENSE` and `THIRD_PARTY_NOTICES`.
