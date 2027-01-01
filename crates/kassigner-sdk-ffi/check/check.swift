// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// The generated Swift binding through `check.py`'s round, over the SDK's
// vectors (`spec/vectors/v110/sdk/`) and the node vectors (`../node/`).
// `build.sh` compiles it on a Mac into one module with `KasSignerSdk.swift`,
// so the names are used as an app importing `KasSignerSdk` uses them, and
// runs it:
//
//   out/swift-check/check-swift spec/vectors/v110/sdk

import Foundation

let KAS: UInt64 = 100_000_000
let ABANDON12_KPUB44 = "kpub2JXpdok4yzBUdLiywgMbE36ixpEnffDhG31kJpRextvhpBQgBJVPcQJ7A99JryUvi8JNBcnzGoiu4qbGcvCfpY1T2RWndCaUjJqhwDSUNw8"
let GROUP = "multi_hd45(2,"
    + "kpub2JKepGqGb3usUsEfD7JgwbFZav8Nu2z4dBZQ42hg8JUGnCbLUb9phbpZW2TQuk2DmayefGMiVzCK7EL9hPbr2K2vVzSk8SpuUwwqTLq8y14,"
    + "kpub2JG8myov28wfetFRquaJtuTJpL3jhYnBhu2V6ZuwHnDqPBAoyqgJKkQiba4wLfU9JcsNBBoBTm7zPtk1Nv4Nn36tUkoZWGUXjWn1aJCajdW,"
    + "kpub2HgQUMVzkWe8YCDJDEg5zdMAiKnFE3inHgrv7VRUCxKanfXpGnPpSut8MQUHYBcSFKxDhNJKCFJTy6BSdUhXKd1VbrFdFRrJ2thq3ZJfPUU)"

func fail(_ what: String) -> Never {
    FileHandle.standardError.write(Data(("check failed: " + what + "\n").utf8))
    exit(1)
}

func check(_ ok: Bool, _ what: String) {
    if !ok { fail(what) }
}

/// `body` refused by the SDK under `name`, or a name starting with it.
func refused(_ name: String, _ body: () throws -> Void) {
    do {
        try body()
    } catch Fault.Sdk(let message) {
        check(message == name || message.hasPrefix(name), "\(name), not \(message)")
        return
    } catch {
        fail("\(name), not \(error)")
    }
    fail("\(name) was not refused")
}

@main
struct Check {
    static func main() throws {
        let args = CommandLine.arguments
        if args.count != 2 { fail("usage: check-swift <spec/vectors/v110/sdk>") }
        let vectors = URL(fileURLWithPath: args[1])
        let nodes = vectors.deletingLastPathComponent().appendingPathComponent("node")
        func vector(_ name: String) throws -> Data {
            try Data(contentsOf: vectors.appendingPathComponent(name))
        }
        func nodeVector(_ name: String) throws -> Data {
            try Data(contentsOf: nodes.appendingPathComponent(name))
        }

        let p = Profile.esp32s3()
        let rates = Rates.mainnet()
        check(p.maxInputs() == 32 && p.maxFrames() == 64, "the ESP32-S3 profile")
        let light = try codes(payload: Data(count: 300), format: "opaque", profile: p)
        let dense = try codes(payload: Data(count: 1000), format: "opaque", profile: p)
        check(light.periodMs() == 600 && dense.periodMs() == 850, "the frame period follows the version")

        // A node's UTXO as the coin a request spends, its covenant with it.
        let bound = String(repeating: "5a", count: 32)
        let utxo = Utxo(
            address: nil, transactionId: String(repeating: "01", count: 32), index: 1, amount: 3 * KAS,
            scriptVersion: 0, script: Data(), blockDaaScore: 90_000_001, isCoinbase: false, covenantId: bound)
        let coin = utxoCoin(utxo: utxo)
        check(coin.covenantId == bound && coin.blockDaaScore == 90_000_001 && coin.isCoinbase == false,
              "a UTXO's covenant goes with its coin")

        // Import and addresses.
        let imported = try readImport(bytes: Data(ABANDON12_KPUB44.utf8))
        check(imported.kind == "account", "an account imported, not \(imported.kind)")
        guard let a = imported.account else { fail("no account in the import") }
        let receive0 = try a.address(chain: 0, index: 0)
        check(receive0.hasPrefix("kaspa:q"), receive0)
        let script0 = try a.script(chain: 0, index: 0)
        check(try addressOfScript(script: script0) == receive0, "the address of a script")
        check(try scriptOfAddress(address: receive0) == script0, "the script of an address")
        check(try a.publicKey(chain: 0, index: 0).count == 64, "a public key, hex")

        // The vector's request, built byte for byte.
        let single = try vector("single.request")
        let s = try summary(kspt: single, profile: p)
        check(s.inputs == 2 && s.totalIn == 5 * KAS && s.outputs.count == 2, "the summary")
        let b = RequestBuilder()
        try b.spendAccount(account: a, chain: 0, index: 0,
                           coin: Coin(txId: String(repeating: "01", count: 32), index: 1, amount: 3 * KAS))
        try b.spendAccount(account: a, chain: 1, index: 3,
                           coin: Coin(txId: String(repeating: "02", count: 32), index: 2, amount: 2 * KAS))
        b.payScript(script: s.outputs[0].script, amount: 4 * KAS)
        b.changeToAccount(account: a, chain: 1, index: 4)
        let built = try b.build(feeRate: 100, rates: rates, profile: p)
        check(built.bytes == single, "the builder builds the vector")
        check(built.signatures == 2 && built.change == s.outputs[1].value, "its change")

        // Its codes through the reader, each matrix rasterized through the
        // unit's decoder.
        let c = try codes(payload: single, format: "kspt", profile: p)
        let reader = Reader(profile: p, slot: 225)
        for k in (0..<Int(c.frames())).reversed() {
            let frame = try c.bytes(index: UInt32(k))
            let m = try c.matrix(index: UInt32(k))
            let size = Int(m.size), modules = [UInt8](m.modules)
            check(modules.count == size * size, "frame \(k)'s matrix")
            let scale = 4, quiet = 4, side = (size + 2 * quiet) * scale
            var px = [UInt8](repeating: 0xff, count: side * side)
            for y in 0..<size {
                for x in 0..<size where modules[y * size + x] != 0 {
                    for dy in 0..<scale {
                        let row = ((y + quiet) * scale + dy) * side + (x + quiet) * scale
                        for dx in 0..<scale { px[row + dx] = 0 }
                    }
                }
            }
            let decoded = try decodeQr(pixels: Data(px), width: UInt32(side), height: UInt32(side), denom: 8)
            check(decoded == frame, "frame \(k) decodes")
            let t = try reader.take(code: frame)
            check(t.whole == (k == 0), "frame \(k) taken: \(t.status)")
        }
        check(try reader.collect() == single, "the reader reassembles the request")
        check(reader.received() == (c.bare() ? 0 : (UInt64(1) << UInt64(c.frames())) - 1), "the reader says every frame is in")
        check(try c.svg(index: 0, module: 4).hasPrefix("<svg"), "an SVG")

        // The reply checked and finished; another request's refused.
        let rep = try vector("single.reply.abandon12")
        let ck = try readReply(request: single, reply: rep, profile: p)
        check(ck.signatures == 2 && ck.present == nil && ck.complete, "the reply checked")
        let f = try finalizeReply(request: single, reply: rep, allowOrphan: false, rates: rates, profile: p)
        check(f.id.count == 64 && f.fee == s.fee, "the reply finished")
        check(f.submitJson.contains("\"mass\":\(f.storageMass)"), "the JSON request commits the mass")
        check(f.restJson.contains("\"amount\":400000000") && !f.restJson.contains("\"mass\""), "the REST body")
        check(!f.submitBorsh.isEmpty, "the Borsh request")
        let sweep = try vector("sweep.request")
        refused("NotTheRequest") { _ = try readReply(request: sweep, reply: rep, profile: p) }
        refused("NotTheRequest") {
            _ = try finalizeReply(request: sweep, reply: rep, allowOrphan: false, rates: rates, profile: p)
        }

        // As a bundle, as the vector, finishing to the same transaction; a
        // coin without its entry refused.
        let bb = RequestBuilder()
        try bb.spendAccount(account: a, chain: 0, index: 0,
                            coin: Coin(txId: String(repeating: "01", count: 32), index: 1, amount: 3 * KAS,
                                       blockDaaScore: 90_000_001, isCoinbase: false))
        try bb.spendAccount(account: a, chain: 1, index: 3,
                            coin: Coin(txId: String(repeating: "02", count: 32), index: 2, amount: 2 * KAS,
                                       blockDaaScore: 90_000_002, isCoinbase: false))
        bb.payScript(script: s.outputs[0].script, amount: 4 * KAS)
        bb.changeToAccount(account: a, chain: 1, index: 4)
        let rb = try bb.buildBundle(feeRate: 100, rates: rates, profile: p)
        check(try rb.bytes == vector("single.bundle"), "the builder builds the bundle vector")
        check(rb.fee == built.fee && rb.change == built.change, "the bundle's fee and change")
        let brep = try vector("single.bundle.reply.abandon12")
        check(try readBundle(request: rb.bytes, reply: brep, profile: p).complete, "the bundle reply checked")
        let fb = try finalizeBundle(request: rb.bytes, reply: brep, allowOrphan: false, rates: rates, profile: p)
        check(fb.id == f.id, "the KSPT's transaction")
        refused("NoEntry { coin: 0 }") { _ = try b.buildBundle(feeRate: 100, rates: rates, profile: p) }

        // In the safe JSON, as the vector: finished once a wallet signed
        // it, refused unsigned.
        let rs = try bb.buildSafeJson(feeRate: 100, rates: rates, profile: p)
        check(try rs.bytes == vector("single.safe.json"), "the builder writes the safe JSON vector")
        check(rs.fee == built.fee && rs.change == built.change, "the safe JSON's fee and change")
        let safe = String(decoding: rs.bytes, as: UTF8.self)
        let signedData = try vector("single.safe.signed.json")
        let signed = String(decoding: signedData, as: UTF8.self)
        let fs = try finalizeSafeJson(request: safe, signedJson: signed, allowOrphan: false, rates: rates, profile: p)
        check(fs.id == f.id, "the safe JSON's transaction is the KSPT's")
        refused("Unsigned { input: 0 }") {
            _ = try finalizeSafeJson(request: safe, signedJson: safe, allowOrphan: false, rates: rates, profile: p)
        }

        let multi = try vector("multisig.request")
        let first = try vector("multisig.reply.abandon12")
        let second = try vector("multisig.reply.zoo12")
        let mc = try readReply(request: multi, reply: first, profile: p)
        check(mc.present == 1 && mc.required == 2 && !mc.complete, "one cosigner of two")
        let merged = try mergeReplies(request: multi, replies: [first, second], profile: p)
        check(try readReply(request: multi, reply: merged, profile: p).complete, "merged complete")
        let fm = try finalizeReply(request: multi, reply: merged, allowOrphan: false, rates: rates, profile: p)
        check(fm.unlocks.count == 1 && fm.unlocks[0].count > 2 * 132, "two signatures and the redeem")

        // A bundle prepared with the group's hint, as the vector; replies
        // merged.
        let g = try Group.fromDescriptor(descriptor: GROUP)
        check(g.required() == 2 && g.total() == 3, "a 2-of-3")
        let hints = Hints()
        try hints.group(input: 0, group: g, cosigner: 0, chain: 0, index: 0, fingerprints: [])
        let bench = try Data(contentsOf: vectors.appendingPathComponent("../../v107/site/pskb_multisig.bin").standardized)
        let prepared = try prepareBundle(bundle: bench, hints: hints, profile: p)
        check(try prepared.bytes == vector("pskb_multisig.request"), "prepared as the vector")
        let bfirst = try vector("pskb_multisig.reply.abandon12")
        let bsecond = try vector("pskb_multisig.reply.zoo12")
        check(try !readBundle(request: prepared.bytes, reply: bfirst, profile: p).complete, "one bundle reply")
        let bmerged = try mergeBundles(request: prepared.bytes, replies: [bfirst, bsecond], profile: p)
        check(try readBundle(request: prepared.bytes, reply: bmerged, profile: p).complete, "bundles merged")
        _ = try finalizeBundle(request: prepared.bytes, reply: bmerged, allowOrphan: false, rates: rates, profile: p)

        // A signed record.
        let record = try vector("message.record")
        let v = try verifyMessage(bytes: record)
        check(v.record.text == "kassigner.org login", "a signed record")
        _ = try verifyMessageAgainst(bytes: record, text: "kassigner.org login", address: v.record.address)
        check(try messageCodes(text: "hello, unit", profile: p).bare(), "a text's codes")
        check(try readImport(bytes: record).kind == "signedMessage", "a record imported")

        // A Time-Locked Savings card: its backup line read and written
        // again, the card made again from its keys, the owner's key found;
        // its claim built and finished as the vectors'; the safe JSON and
        // impossible times refused.
        let line = String(decoding: try vector("savings.backup"), as: UTF8.self)
        let card = try Card.fromBackup(line: line)
        check(try card.backup() == line, "the backup line written again")
        check(card.unlockMs() == 1_798_761_600_000, "the moment it unlocks")
        check(card.unlockDay() == 1 && card.unlockMonth() == 1 && card.unlockYear() == 2027, "its day")
        check(card.unlockHour() == 0 && card.unlockMinute() == 0, "its time of day")
        check(try card.owner() == receive0, "its owner")
        let again = try Card.savings(owner: card.owner(), recovery: card.recovery(),
                                     day: 1, month: 1, year: 2027, hour: 0, minute: 0)
        check(try again.backup() == line, "made again")
        let eve = try Card.savings(owner: card.owner(), recovery: nil,
                                   day: 31, month: 12, year: 2026, hour: 23, minute: 59)
        check(eve.unlockHour() == 23 && eve.unlockMinute() == 59, "a time of day")
        check(eve.unlockMs() == card.unlockMs() - 60_000, "a minute before")
        check(try eve.backup().contains(",31/12/2026 23:59,"), "its line, to the minute")
        let signer = try card.signer(account: a, depth: 20)
        check(signer?.index == 0 && signer?.recovers == false, "the owner's key found")
        guard let to = try summary(kspt: vector("savings.request"), profile: p).outputs[0].address else {
            fail("the claim pays an address")
        }
        let cb = RequestBuilder()
        cb.lockUntil(lockTime: card.unlockMs())
        try cb.spendCardAs(card: card,
                           coin: Coin(txId: String(repeating: "01", count: 32), index: 1, amount: 5 * KAS,
                                      blockDaaScore: 90_000_001, isCoinbase: false),
                           account: a, index: 0)
        try cb.spendCard(card: card,
                         coin: Coin(txId: String(repeating: "02", count: 32), index: 2, amount: 3 * KAS,
                                    blockDaaScore: 90_000_002, isCoinbase: false))
        try cb.sweepTo(address: to)
        let claim = try cb.build(feeRate: 100, rates: rates, profile: p)
        check(try claim.bytes == vector("savings.request"), "the claim, the vector's KSPT")
        let claimBundle = try cb.buildBundle(feeRate: 100, rates: rates, profile: p)
        check(try claimBundle.bytes == vector("savings.bundle"), "the claim, the vector's bundle")
        for (seed, entry) in [("abandon12", "claim"), ("zoo12", "recover")] {
            let fk = try finalizeReply(request: claim.bytes, reply: vector("savings.reply.\(seed)"),
                                       allowOrphan: false, rates: rates, profile: p)
            let fb = try finalizeBundle(request: claimBundle.bytes, reply: vector("savings.bundle.reply.\(seed)"),
                                        allowOrphan: false, rates: rates, profile: p)
            let signed = String(decoding: try vector("savings.\(entry).signed.json"), as: UTF8.self)
            check(signed.hasPrefix("{\"id\":\"\(fk.id)\"") && fb.id == fk.id,
                  "the \(entry) finished as the SDK finished it")
        }
        refused("CardInSafeJson { coin: 0 }") { _ = try cb.buildSafeJson(feeRate: 100, rates: rates, profile: p) }
        refused("Date") {
            _ = try Card.savings(owner: card.owner(), recovery: nil, day: 29, month: 2, year: 2027, hour: 0, minute: 0)
        }
        refused("Date") {
            _ = try Card.savings(owner: card.owner(), recovery: nil, day: 1, month: 1, year: 2027, hour: 24, minute: 0)
        }
        refused("Date") {
            _ = try Card.savings(owner: card.owner(), recovery: nil, day: 1, month: 1, year: 2027, hour: 0, minute: 60)
        }

        // Covenants, as the vectors: an output starts one or continues a
        // coin's, named by the coin whose input authorizes it; one ends
        // only on the request's word; a bundle carries no bound output.
        let covenantScript = Data([0xaa, 0x20] + [UInt8](repeating: 0x77, count: 32) + [0x87])
        func covenantBuilder(_ covenant: String?, _ outputs: Int) throws -> RequestBuilder {
            let cv = RequestBuilder()
            for n in [UInt32(1), 2] {
                try cv.spendAccount(
                    account: a, chain: 0, index: n,
                    coin: Coin(txId: String(repeating: String(format: "%02x", n), count: 32), index: n,
                               amount: 1000 * KAS, blockDaaScore: 0, isCoinbase: false,
                               covenantId: n == 1 ? covenant : nil))
            }
            for _ in 0..<outputs {
                cv.payScript(script: covenantScript, amount: 100 * KAS)
            }
            cv.changeToAccount(account: a, chain: 1, index: 0)
            return cv
        }
        let start = try covenantBuilder(nil, 2)
        try start.startCovenant(output: 0, coin: 0)
        try start.startCovenant(output: 1, coin: 0)
        let started = try start.build(feeRate: 100, rates: rates, profile: p)
        check(try started.bytes == vector("covenant.start.request"), "a covenant started, the vector's KSPT")
        let cs = try summary(kspt: started.bytes, profile: p)
        guard let made = cs.outputs[0].covenantId else { fail("the started output is bound") }
        check(cs.version == 1 && made.count == 64, "version 1, the new covenant's id")
        check(cs.outputs[1].covenantId == made
                && cs.outputs[0].authorizingInput == 0 && cs.outputs[1].authorizingInput == 0
                && cs.outputs[2].covenantId == nil && cs.outputs[2].authorizingInput == nil,
              "both outputs of the one covenant, the change not bound")
        check(try summary(kspt: single, profile: p).version == 0 && s.outputs[0].covenantId == nil,
              "a plain send")
        let fc = try finalizeReply(request: started.bytes, reply: vector("covenant.start.reply.abandon12"),
                                   allowOrphan: false, rates: rates, profile: p)
        check(fc.fee == started.fee, "the fee the request found")
        check(fc.submitJson.components(separatedBy: "\"computeBudget\":10").count - 1 == 2
                && fc.submitJson.contains("\"sigOpCount\":0"),
              "each input's compute budget")
        let startSafe = try start.buildSafeJson(feeRate: 100, rates: rates, profile: p)
        check(String(decoding: startSafe.bytes, as: UTF8.self).contains("\"version\":1"),
              "the safe JSON, version 1")
        refused("CovenantInBundle") { _ = try start.buildBundle(feeRate: 100, rates: rates, profile: p) }

        let ends = try covenantBuilder(bound, 1)
        refused("CovenantBound { coin: 0 }") { _ = try ends.build(feeRate: 100, rates: rates, profile: p) }
        ends.endCovenants()
        let ended = try ends.build(feeRate: 100, rates: rates, profile: p)
        check(try summary(kspt: ended.bytes, profile: p).version == 0, "ended on the request's word")

        let goOn = try covenantBuilder(bound, 1)
        try goOn.continueCovenant(output: 0, coin: 0)
        let continued = try goOn.build(feeRate: 100, rates: rates, profile: p)
        check(try continued.bytes == vector("covenant.continue.request"),
              "a covenant continued, the vector's KSPT")
        let cc = try summary(kspt: continued.bytes, profile: p).outputs[0]
        check(cc.covenantId == bound && cc.authorizingInput == 0, "under its coin's id")
        refused("BadBinding { output: 1 }") { try goOn.startCovenant(output: 1, coin: 0) }
        try goOn.continueCovenant(output: 0, coin: 1)
        refused("BadBinding { output: 0 }") { _ = try goOn.build(feeRate: 100, rates: rates, profile: p) }

        // A refusal, by the SDK's name.
        refused("Empty") { _ = try RequestBuilder().build(feeRate: 100, rates: rates, profile: p) }

        // A node, both encodings: each request as the vector, each reply
        // read.
        let addresses = String(decoding: try nodeVector("utxos.request.json"), as: UTF8.self)
            .split(separator: "\"").map(String.init).filter { $0.hasPrefix("kaspa") }
        check(addresses.count == 5, "the five addresses")
        for encoding in ["borsh", "json"] {
            let node = try Node(encoding: encoding)
            check(node.encoding() == encoding && node.isText() == (encoding == "json"), "a \(encoding) node")
            check(try node.getServerInfo(id: 7) == nodeVector("server_info.request.\(encoding)"), "getServerInfo, \(encoding)")
            check(try node.getFeeEstimate(id: 7) == nodeVector("fee_estimate.request.\(encoding)"), "getFeeEstimate, \(encoding)")
            check(try node.getUtxosByAddresses(id: 7, addresses: addresses) == nodeVector("utxos.request.\(encoding)"),
                  "getUtxosByAddresses, \(encoding)")
            check(try node.submitTransaction(id: 7, finalized: f) == nodeVector("single.submit.request.\(encoding)"),
                  "submitTransaction, \(encoding)")

            let answer = try node.read(message: nodeVector("utxos.reply.\(encoding)"))
            check(answer.id == 7 && answer.kind == "reply" && answer.call == "getUtxosByAddresses", "utxos, \(encoding)")
            guard let utxos = answer.utxos else { fail("no coins in the utxos reply, \(encoding)") }
            check(utxos.count == 6 && utxos[1].amount == UInt64.max, "a u64 of sompi, exact")
            check(utxos[0].address == addresses[0] && utxos[5].address == nil, "the addresses")
            let info = try node.read(message: nodeVector("server_info.reply.\(encoding)")).serverInfo
            check(info?.network == "mainnet" && info?.rpcApiVersion == 1 && info?.hasUtxoIndex == true, "info, \(encoding)")
            let fe = try node.read(message: nodeVector("fee_estimate.reply.\(encoding)")).feeEstimate
            check(fe?.priority.feeRate == 2 && fe?.normal.count == 2 && fe?.low.first?.estimatedSeconds == 60,
                  "fees, \(encoding)")
            let submitted = try node.read(message: nodeVector("submit.reply.\(encoding)"))
            check(submitted.transactionId == String(repeating: "ab", count: 32), "submitted, \(encoding)")
            let refusal = try node.read(message: nodeVector("submit.error.\(encoding)"))
            check(refusal.kind == "error" && (refusal.error ?? "").contains("orphan is disallowed"), "refused, \(encoding)")

            // A covenant's coins, in pages: the cursor of one answer is the
            // next request's.
            let covenants = ["c0", "c1"].map { String(repeating: $0, count: 32) }
            let kept = [Data(repeating: 0x21, count: 34)]
            let page = try node.read(message: nodeVector("covenant_utxos.reply.\(encoding)"))
            check(page.utxos?.count == 6 && page.missingIndex == nil, "a page, \(encoding)")
            check(try node.getUtxosByCovenantIds(id: 7, covenantIds: covenants, scripts: kept, fromDaaScore: 1001,
                                                 toDaaScore: UInt64.max, cursor: page.nextCursor, budget: 250)
                == nodeVector("covenant_utxos.request.\(encoding)"), "the next page, \(encoding)")
            check(try node.read(message: nodeVector("covenant_utxos_last.reply.\(encoding)")).nextCursor == nil,
                  "the last page, \(encoding)")
            let empty = try node.read(message: nodeVector("covenant_utxos_empty.reply.\(encoding)"))
            check(empty.utxos == [] && empty.missingIndex == nil && empty.nextCursor == page.nextCursor,
                  "an empty page, \(encoding)")
            let lacks = try node.read(message: nodeVector("covenant_utxos_no_index.error.\(encoding)"))
            check(lacks.missingIndex == "covenant" && lacks.utxos == nil, "no covenant index, \(encoding)")
            let neither = try node.read(message: nodeVector("covenant_utxos_no_utxoindex.error.\(encoding)"))
            check(neither.missingIndex == "utxo", "no UTXO index, \(encoding)")
            refused("TooLong") {
                _ = try node.getUtxosByCovenantIds(id: 7, covenantIds: covenants, scripts: [], budget: 5001)
            }
        }
        // An answer made by hand, as before this call.
        let old = Answer(id: 1, kind: "reply", call: nil, error: nil, serverInfo: nil, feeEstimate: nil, utxos: nil,
                         transactionId: nil)
        check(old.nextCursor == nil && old.missingIndex == nil, "the new fields are none")
        check(try Node(encoding: "borsh").defaultPort() == 17110, "the Borsh port")
        let json = try nodeVector("utxos.reply.json")
        refused("Malformed { at: ") { _ = try Node(encoding: "borsh").read(message: json) }

        try passedOn(vectors)

        print("kassigner_sdk \(version()) through Swift: the round holds")
    }

    /// What the layer passes on, held to values it does not make: the seven
    /// calls that take signed copies with no request, a reply to another
    /// request, a message's parts, places of three different numbers, an
    /// orphan allowed or not, and every field of an answer and an import.
    static func passedOn(_ vectors: URL) throws {
        func vector(_ name: String) throws -> Data {
            try Data(contentsOf: vectors.appendingPathComponent(name))
        }
        func text(_ data: Data) -> String { String(decoding: data, as: UTF8.self) }
        func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }
        func id(_ n: UInt32) -> String { String(repeating: String(format: "%02x", n), count: 32) }
        func entered(_ n: UInt32, _ amount: UInt64) -> Coin {
            Coin(txId: id(n), index: n, amount: amount, blockDaaScore: 90_000_000 + UInt64(n), isCoinbase: false)
        }
        let p = Profile.esp32s3()
        let rates = Rates.mainnet()
        let a = try Account.fromKpub(kpub: ABANDON12_KPUB44)
        let receive0 = try a.address(chain: 0, index: 0)
        let single = try vector("single.request")
        let rep = try vector("single.reply.abandon12")
        let brep = try vector("single.bundle.reply.abandon12")
        let singleBundle = try vector("single.bundle")

        // Signed copies with no request, KSPT and bundle: read, merged (a
        // cosigner in two copies kept once) and finished to the request's
        // transaction.
        let kfirst = try vector("multisig.reply.abandon12")
        let ksecond = try vector("multisig.reply.zoo12")
        check(try !readSignedReply(signedTx: kfirst, profile: p).complete, "one signed copy")
        let kmerged = try mergeSignedReplies(copies: [kfirst, ksecond], profile: p)
        check(try readSignedReply(signedTx: kmerged, profile: p).complete, "signed copies merged")
        check(try mergeSignedReplies(copies: [kmerged, kfirst], profile: p) == kmerged, "a cosigner held once")
        let kalone = try finalizeSignedReply(signedTx: kmerged, allowOrphan: false, rates: rates, profile: p)
        let kwith = try finalizeReply(request: vector("multisig.request"), reply: kmerged, allowOrphan: false,
                                      rates: rates, profile: p)
        check(kalone.id == kwith.id, "the request's transaction")
        refused("NotTheRequest") { _ = try mergeSignedReplies(copies: [kfirst, rep], profile: p) }
        let bfirst = try vector("pskb_multisig.reply.abandon12")
        let bsecond = try vector("pskb_multisig.reply.zoo12")
        check(try !readSignedBundle(signedTx: bfirst, profile: p).complete, "one signed bundle")
        let bsigned = try mergeSignedBundles(copies: [bfirst, bsecond, bfirst], profile: p)
        check(try readSignedBundle(signedTx: bsigned, profile: p).complete, "signed bundles merged")
        let balone = try finalizeSignedBundle(signedTx: bsigned, allowOrphan: false, rates: rates, profile: p)
        let bwith = try finalizeBundle(request: vector("pskb_multisig.request"), reply: bsigned, allowOrphan: false,
                                       rates: rates, profile: p)
        check(balone.id == bwith.id, "the bundle's transaction")

        // A reply to another request is refused by every function that takes
        // both.
        let other = try vector("pskb_multisig.request")
        let sweep = try vector("sweep.request")
        let safe = text(try vector("single.safe.json"))
        let safeSigned = text(try vector("single.safe.signed.json"))
        let otherSafe = text(try vector("multisig.safe.json"))
        refused("NotTheRequest") { _ = try readBundle(request: other, reply: brep, profile: p) }
        refused("NotTheRequest") {
            _ = try finalizeBundle(request: other, reply: brep, allowOrphan: false, rates: rates, profile: p)
        }
        refused("Check(BadSignature { input: 0 })") {
            _ = try mergeBundles(request: other, replies: [brep], profile: p)
        }
        refused("NotTheRequest") { _ = try mergeReplies(request: sweep, replies: [rep], profile: p) }
        refused("NotTheRequest") {
            _ = try finalizeSafeJson(request: otherSafe, signedJson: safeSigned, allowOrphan: false,
                                     rates: rates, profile: p)
        }

        // A signed message is held to the text and the address asked for, and
        // its parts are the record's.
        let record = try vector("message.record")
        let signedBy = "kaspa:qqd6e65yefepe9wk0m9vuxdufxd80sphy67gwwd0vdaumzdt4tc9s3qt0lqeh"
        let elsewhere = try a.address(chain: 0, index: 1)
        refused("OtherText") {
            _ = try verifyMessageAgainst(bytes: record, text: "kassigner.org logout", address: signedBy)
        }
        refused("OtherAddress") {
            _ = try verifyMessageAgainst(bytes: record, text: "kassigner.org login", address: elsewhere)
        }
        let verified = try verifyMessage(bytes: record)
        let signature = text(record).components(separatedBy: "\n")[4]
        check(verified.record.address == signedBy && verified.record.signature == signature, "a record's parts")
        check(verified.key == "1bacea84ca721c95d67ecace19bc499a77c03726bc8739af637bcd89abaaf058", "its key")

        // A group's places, cosigner, chain and index three different
        // numbers, as rusty-kaspa's own wallet makes their addresses.
        let file = vectors.deletingLastPathComponent().appendingPathComponent("multisig/groups.json")
        guard let groups = try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any],
              let all = groups["groups"] as? [[String: Any]],
              let trio = all.first(where: { $0["required"] as? Int == 2 && ($0["members"] as? [Int])?.count == 3 }),
              let keys = trio["stored_order_kpub"] as? [String],
              let wallets = trio["wallets"] as? [[String: Any]],
              let accounts = groups["account_kpubs"] as? [String],
              let olds = groups["one_of_one_script_addresses"] as? [[String: Any]],
              let older = (olds.first(where: { $0["mnemonic"] as? Int == 0 })?["change"] as? [String])?[2]
        else { fail("the multisig vectors do not read") }
        func place(_ cosigner: Int, _ chain: Int, _ index: Int) -> String {
            let wallet = wallets.first { $0["cosigner_index"] as? Int == cosigner }
            guard let found = wallet?[chain == 0 ? "receive" : "change"] as? [String] else {
                fail("no wallet of cosigner \(cosigner)")
            }
            return found[index]
        }
        let line = "multi_hd45(2," + keys.joined(separator: ",") + ")"
        let t = try Group.fromDescriptor(descriptor: line)
        let redeem = "52207e9755880bc1a629ecb05cd64ce2eb1c979527329084ab06bdb7c0011ed04af6"
            + "207293a97b1ba04ca6723d3bdc6b49e22bb1b022eac3645c21228331831ffa0148"
            + "20744b63efec399259e620f61eca757b8ae4379e599aa14be32a5c21504d50a65353ae"
        check(try t.address(cosigner: 2, chain: 0, index: 1) == place(2, 0, 1), "a group's address")
        check(try t.address(cosigner: 0, chain: 1, index: 2) == place(0, 1, 2), "a group's change address")
        check(try t.script(cosigner: 2, chain: 0, index: 1) == scriptOfAddress(address: place(2, 0, 1)), "its script")
        check(try hex(t.redeem(cosigner: 2, chain: 0, index: 1)) == redeem, "its redeem script")
        check(!t.paysAKey(), "a group of three pays a script")
        func paid(_ request: Request, _ k: Int) throws -> String? {
            try summary(kspt: request.bytes, profile: p).outputs[k].address
        }
        let tb = RequestBuilder()
        try tb.spendGroup(group: t, cosigner: 2, chain: 0, index: 1, coin: entered(1, 5 * KAS))
        try tb.pay(address: receive0, amount: KAS)
        tb.changeToGroup(group: t, cosigner: 0, chain: 1, index: 2)
        let tr = try tb.build(feeRate: 100, rates: rates, profile: p)
        check(hex(tr.bytes).contains(redeem), "a group's coin, by its place")
        check(try paid(tr, 1) == place(0, 1, 2), "the change to its place")
        check(tr.fee == 100 * tr.mass && tr.mass != tr.fee, "the mass the fee is over")
        let ts = RequestBuilder()
        try ts.spendAccount(account: a, chain: 1, index: 7, coin: entered(1, 5 * KAS))
        try ts.sweepToGroup(group: t, cosigner: 2, chain: 0, index: 1)
        let swept = try ts.build(feeRate: 100, rates: rates, profile: p)
        check(try paid(swept, 0) == place(2, 0, 1), "a sweep to its place")

        // A group of one key, and the 1-of-1 address older releases gave its
        // places.
        let alone = try Group.fromDescriptor(descriptor: "multi_hd45(1,\(accounts[0]))")
        check(alone.paysAKey(), "a group of one pays its key")
        check(try alone.oneOfOneAddress(cosigner: 0, chain: 1, index: 2) == older, "a 1-of-1 address")
        let ob = RequestBuilder()
        try ob.spendGroupOneOfOne(group: alone, cosigner: 0, chain: 1, index: 2, coin: entered(1, 5 * KAS))
        try ob.sweepTo(address: receive0)
        let olderScript = hex(try scriptOfAddress(address: older))
        check(try hex(ob.build(feeRate: 100, rates: rates, profile: p).bytes).contains(olderScript),
              "a 1-of-1 coin, by its place")

        // An account's places: change 4, which the single request pays; and
        // the hint of a `22'` coin, its record the input, the chain and the
        // index.
        let s = try summary(kspt: single, profile: p)
        check(try a.address(chain: 1, index: 4) == s.outputs[1].address, "an account's address")
        let key = try a.publicKey(chain: 1, index: 4)
        check(try hex(a.script(chain: 1, index: 4)) == "20\(key)ac", "its key")
        let kcc3 = try Kcc3Address.read(address: "kaspa:pq02dzckvs0g6hhl9s9c484fv0wsd93sltwct9symfad4yw062w5y4v4mtlxa")
        let kb = RequestBuilder()
        try kb.spendKcc3(address: kcc3, coin: entered(1, 5 * KAS), chain: 1, index: 7)
        try kb.sweepTo(address: receive0)
        check(try hex(kb.build(feeRate: 100, rates: rates, profile: p).bytes).hasSuffix("46000100000007000000"),
              "a 22' coin's place")

        // The hints of a bundle: each key's path, with its seed's fingerprint.
        func hinted(_ request: Request, _ hints: Hints) throws -> (UInt32, String) {
            let made = try prepareBundle(bundle: request.bytes, hints: hints, profile: p)
            check(made.inputs == 1 && made.text == text(made.bytes), "one input, and its text")
            let digits = Array(made.text.utf8.dropFirst(4))
            let doc = stride(from: 0, to: digits.count, by: 2).compactMap {
                UInt8(String(decoding: digits[$0..<($0 + 2)], as: UTF8.self), radix: 16)
            }
            return (made.signatures, String(decoding: doc, as: UTF8.self))
        }
        func path(_ fingerprint: String, _ at: String) -> String {
            "\"keyFingerprint\":\"\(fingerprint)\",\"derivationPath\":\"\(at)\""
        }
        let groupHints = Hints()
        try groupHints.group(input: 0, group: t, cosigner: 2, chain: 0, index: 1,
                             fingerprints: ["01020304", "", "0a0b0c0d"])
        let (needs, groupDoc) = try hinted(tb.buildBundle(feeRate: 100, rates: rates, profile: p), groupHints)
        check(needs == 2, "two signatures of three keys")
        for fingerprint in ["01020304", "00000000", "0a0b0c0d"] {
            check(groupDoc.contains(path(fingerprint, "m/45'/111111'/0'/2/0/1")), "a group's hint, \(fingerprint)")
        }
        let accountHints = Hints()
        try accountHints.account(input: 0, account: a, chain: 1, index: 7, fingerprint: "0a0b0c0d")
        let (_, accountDoc) = try hinted(ts.buildBundle(feeRate: 100, rates: rates, profile: p), accountHints)
        check(accountDoc.contains(path("0a0b0c0d", "m/44'/111111'/0'/1/7")), "an account's hint")

        // Every way to finish says whether the node may hold an orphan.
        for orphan in [true, false] {
            let finished = [
                try finalizeReply(request: single, reply: rep, allowOrphan: orphan, rates: rates, profile: p),
                try finalizeSignedReply(signedTx: rep, allowOrphan: orphan, rates: rates, profile: p),
                try finalizeSafeJson(request: safe, signedJson: safeSigned, allowOrphan: orphan, rates: rates, profile: p),
                try finalizeBundle(request: singleBundle, reply: brep, allowOrphan: orphan, rates: rates, profile: p),
                try finalizeSignedBundle(signedTx: brep, allowOrphan: orphan, rates: rates, profile: p),
            ]
            for (k, f) in finished.enumerated() {
                check(f.submitJson.contains("\"allowOrphan\":\(orphan)"), "finish \(k), an orphan \(orphan)")
            }
            check(finished[0].computeMass == 3154 && finished[0].storageMass == 4212, "the masses")
        }

        // The fields of a summary, and of a bundle's.
        check(s.totalOut == s.outputs[0].value + s.outputs[1].value && s.fee == s.totalIn - s.totalOut, "the sums")
        check(s.outpoints == [id(1) + ":1", id(2) + ":2"], "the coins spent")
        check(try s.signatures == 0 && summary(kspt: rep, profile: p).signatures == 2, "the signatures carried")
        let bs = try bundleSummary(envelope: brep, profile: p)
        check(bs.outputs == s.outputs && bs.outpoints == s.outpoints && bs.totalIn == s.totalIn
                && bs.fee == s.fee && bs.signatures == 2, "and a bundle's")

        // What an import gives, by its kind.
        let cosigner = try readImport(bytes: Data("[73c5da0a/45'/111111'/0']\(accounts[0])".utf8))
        check(cosigner.kind == "cosigner" && cosigner.fingerprint == "73c5da0a", "a cosigner's fingerprint")
        let itsAddress = try Account.fromKpub(kpub: accounts[0]).address(chain: 0, index: 1)
        check(try cosigner.account?.address(chain: 0, index: 1) == itsAddress, "its key")
        let described = try readImport(bytes: Data("# a group\n\(line)\n".utf8))
        check(described.kind == "descriptor" && described.descriptor == line, "a descriptor's line")
        check(try described.group?.address(cosigner: 2, chain: 0, index: 1) == place(2, 0, 1), "its group")
        let met = try readImport(bytes: Data(kcc3.text().utf8))
        check(met.kind == "kcc3Address" && met.kcc3Address?.text() == kcc3.text(), "a 22' address")
        check(try readImport(bytes: record).signedMessage == verified.record, "an imported record's parts")
        check(cosigner.group == nil && cosigner.descriptor == nil && described.account == nil
                && described.fingerprint == nil && met.account == nil && met.signedMessage == nil,
              "nothing of another kind")

        // Every field of a coin, of the node's state and of its fee rates;
        // where the vectors hold the same number in two of them, one is
        // changed first.
        let nodes = vectors.deletingLastPathComponent().appendingPathComponent("node")
        let json = try Node(encoding: "json")
        func told(_ name: String, _ from: String, _ to: String) throws -> Answer {
            let reply = text(try Data(contentsOf: nodes.appendingPathComponent(name)))
            check(reply.contains(from), "\(name) has \(from)")
            return try json.read(message: Data(reply.replacingOccurrences(of: from, with: to).utf8))
        }
        guard let coins = try told("utxos.reply.json", "\"scriptPublicKey\":\"00002121",
                                   "\"scriptPublicKey\":\"00012121").utxos else { fail("no coins") }
        check(coins[0].transactionId == id(1) && coins[0].amount == 123_456_789, "the coin")
        check(coins[0].index == 1 && coins[1].index == 2 && coins[2].index == 3, "its place")
        check(coins[0].scriptVersion == 1 && coins[1].scriptVersion == 0, "its script's version")
        check(coins[0].script == Data(repeating: 0x21, count: 34) && coins[1].script == Data(repeating: 0x22, count: 34),
              "its script")
        check(coins[0].blockDaaScore == 1001 && coins[1].blockDaaScore == 1002 && coins[2].blockDaaScore == 1003,
              "its score")
        check(!coins[0].isCoinbase && !coins[1].isCoinbase && coins[2].isCoinbase, "a coinbase's")
        check(coins[0].covenantId == nil && coins[1].covenantId == String(repeating: "c0", count: 32), "its covenant")
        guard let state = try told("server_info.reply.json", "\"rpcApiRevision\":1", "\"rpcApiRevision\":9").serverInfo
        else { fail("no server info") }
        check(state.rpcApiVersion == 1 && state.rpcApiRevision == 9 && state.serverVersion == "2.3.0",
              "the version and its revision")
        check(state.hasUtxoIndex && !state.isSynced && state.virtualDaaScore == 475_165_565, "the node's state")
        let feeReply = try Data(contentsOf: nodes.appendingPathComponent("fee_estimate.reply.json"))
        guard let rated = try json.read(message: feeReply).feeEstimate else { fail("no fee estimate") }
        check(rated.priority.feerate == 1.0000001 && rated.priority.estimatedSeconds == 0.004, "a rate and its time")
        check(rated.normal[1].estimatedSeconds == 12.25 && rated.normal[1].feeRate == 1, "the next")
    }
}
