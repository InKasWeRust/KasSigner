// KasSigner — Air-gapped offline signing device for Kaspa
// Copyright (C) 2025-2026 KasSigner Project (kassigner@proton.me)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// The generated Kotlin binding over the SDK's vectors
// (`spec/vectors/v110/sdk/`), on a JVM with JNA: `check.py`'s round but for
// the savings cards, the covenants, and a node's requests and errors other than
// for a covenant's coins.
//
//   java -cp <binding and check>:jna.jar -Djna.library.path=<dir with the library> CheckKt <vectors dir>

import java.io.File
import org.kassigner.sdk.*

const val ABANDON12_KPUB44 = "kpub2JXpdok4yzBUdLiywgMbE36ixpEnffDhG31kJpRextvhpBQgBJVPcQJ7A99JryUvi8JNBcnzGoiu4qbGcvCfpY1T2RWndCaUjJqhwDSUNw8"
const val KAS = 100_000_000UL

fun must(ok: Boolean, what: String) { if (!ok) throw AssertionError(what) }

/** `block` must be refused by the SDK with exactly `name`. */
fun refused(name: String, what: String, block: () -> Unit) {
    try { block() } catch (e: Fault.Sdk) { must(e.message == name, "$what: ${e.message}"); return }
    throw AssertionError(what)
}

fun main(args: Array<String>) {
    val vectors = File(args[0])
    fun vector(name: String) = File(vectors, name).readBytes()

    val p = Profile.esp32s3()
    val rates = Rates.mainnet()
    must(p.maxInputs() == 32u && p.maxFrames() == 64u, "the ESP32-S3 profile")
    must(codes(ByteArray(300), "opaque", p).periodMs() == 600u, "versions 6 and 7: 600 ms")
    must(codes(ByteArray(1000), "opaque", p).periodMs() == 850u, "versions 8 and 9: 850 ms")

    // Import and addresses.
    val i = readImport(ABANDON12_KPUB44.toByteArray())
    must(i.kind == "account" && i.account != null, "the kpub imports as an account")
    val a = i.account!!
    val receive0 = a.address(0u, 0u)
    must(receive0.startsWith("kaspa:q"), receive0)
    must(addressOfScript(a.script(0u, 0u)) == receive0, "a script's address")
    must(a.publicKey(0u, 0u).length == 64, "a public key, hex")

    // The vector's request, built byte for byte; its payee read off output 0.
    val single = vector("single.request")
    val s = summary(single, p)
    must(s.inputs == 2u && s.totalIn == 5UL * KAS && s.outputs.size == 2, "the request's summary")
    val b = RequestBuilder()
    b.spendAccount(a, 0u, 0u, Coin(txId = "01".repeat(32), index = 1u, amount = 3UL * KAS))
    b.spendAccount(a, 1u, 3u, Coin(txId = "02".repeat(32), index = 2u, amount = 2UL * KAS))
    b.payScript(s.outputs[0].script, 4UL * KAS)
    b.changeToAccount(a, 1u, 4u)
    val r = b.build(100UL, rates, p)
    must(r.bytes.contentEquals(single), "the builder builds the vector")
    must(r.signatures == 2u && r.change == s.outputs[1].value, "its signatures and change")

    // Its codes through the reader, each matrix through the unit's decoder.
    val c = codes(single, "kspt", p)
    val reader = Reader(p, 225u)
    for (k in (c.frames().toInt() - 1) downTo 0) {
        val frame = c.bytes(k.toUInt())
        val m = c.matrix(k.toUInt())
        val size = m.size.toInt()
        must(m.modules.size == size * size, "a matrix is square")
        val scale = 4; val quiet = 4
        val side = (size + 2 * quiet) * scale
        val px = ByteArray(side * side) { 0xff.toByte() }
        for (y in 0 until size) for (x in 0 until size) if (m.modules[y * size + x] != 0.toByte()) {
            for (dy in 0 until scale) {
                val row = ((y + quiet) * scale + dy) * side + (x + quiet) * scale
                for (dx in 0 until scale) px[row + dx] = 0
            }
        }
        must(decodeQr(px, side.toUInt(), side.toUInt(), 8u).contentEquals(frame), "frame $k decodes")
        val t = reader.take(frame)
        must(t.whole == (k == 0), "frame $k: ${t.status}")
    }
    must(reader.collect().contentEquals(single), "the frames give the request back")
    must(c.svg(0u, 4u).startsWith("<svg"), "a code as SVG")

    // The reply checked and finished; another request's refused.
    val rep = vector("single.reply.abandon12")
    val ck = readReply(single, rep, p)
    must(ck.signatures == 2u && ck.present == null && ck.complete, "the reply checks")
    val f = finalizeReply(single, rep, false, rates, p)
    must(f.id.length == 64 && f.fee == s.fee, "the finished transaction")
    must(f.submitJson.contains("\"mass\":${f.storageMass}"), "its storage mass committed")
    must(f.restJson.contains("\"amount\":400000000") && !f.restJson.contains("\"mass\""), "its REST form")
    refused("NotTheRequest", "another request's reply was taken") { readReply(vector("sweep.request"), rep, p) }
    refused("NotTheRequest", "another request's reply was finished") { finalizeReply(vector("sweep.request"), rep, false, rates, p) }

    // As a PSKB, as the vector, finishing to the same transaction; a coin
    // without its entry refused.
    val bb = RequestBuilder()
    bb.spendAccount(a, 0u, 0u, Coin("01".repeat(32), 1u, 3UL * KAS, 90000001UL, false))
    bb.spendAccount(a, 1u, 3u, Coin("02".repeat(32), 2u, 2UL * KAS, 90000002UL, false))
    bb.payScript(s.outputs[0].script, 4UL * KAS)
    bb.changeToAccount(a, 1u, 4u)
    val rb = bb.buildBundle(100UL, rates, p)
    must(rb.bytes.contentEquals(vector("single.bundle")), "the builder builds the PSKB vector")
    must(rb.fee == r.fee && rb.change == r.change, "the same fee and change")
    val brep = vector("single.bundle.reply.abandon12")
    must(readBundle(rb.bytes, brep, p).complete, "the PSKB reply checks")
    must(finalizeBundle(rb.bytes, brep, false, rates, p).id == f.id, "the KSPT's transaction")
    refused("NoEntry { coin: 0 }", "a coin without its entry was put in a PSKB") { b.buildBundle(100UL, rates, p) }

    // In the safe JSON, as the vector: finished once signed, refused unsigned.
    val rs = bb.buildSafeJson(100UL, rates, p)
    must(rs.bytes.contentEquals(vector("single.safe.json")), "the builder writes the safe JSON vector")
    val safe = String(rs.bytes)
    val signed = String(vector("single.safe.signed.json"))
    must(finalizeSafeJson(safe, signed, false, rates, p).id == f.id, "the KSPT's transaction, from the safe JSON")
    refused("Unsigned { input: 0 }", "an unsigned transaction was finished") { finalizeSafeJson(safe, safe, false, rates, p) }

    passedOn(vectors)

    println("kassigner_sdk through Kotlin: the round holds")
}

fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

/**
 * What the layer passes on, held to values it does not make: the seven calls
 * that take signed copies with no request, a reply to another request, a
 * message's parts, places of three different numbers, an orphan allowed or
 * not, and every field of an answer and an import.
 */
fun passedOn(vectors: File) {
    fun vector(name: String) = File(vectors, name).readBytes()
    fun entered(n: Int, amount: ULong) =
        Coin("%02x".format(n).repeat(32), n.toUInt(), amount, 90_000_000UL + n.toULong(), false)
    val p = Profile.esp32s3()
    val rates = Rates.mainnet()
    val a = Account.fromKpub(ABANDON12_KPUB44)
    val receive0 = a.address(0u, 0u)
    val single = vector("single.request")
    val rep = vector("single.reply.abandon12")
    val brep = vector("single.bundle.reply.abandon12")

    // Signed copies with no request, KSPT and bundle: read, merged (a cosigner
    // in two copies kept once) and finished to the request's transaction.
    val kfirst = vector("multisig.reply.abandon12")
    val ksecond = vector("multisig.reply.zoo12")
    must(!readSignedReply(kfirst, p).complete, "one signed copy")
    val kmerged = mergeSignedReplies(listOf(kfirst, ksecond), p)
    must(readSignedReply(kmerged, p).complete, "signed copies merged")
    must(mergeSignedReplies(listOf(kmerged, kfirst), p).contentEquals(kmerged), "a cosigner held once")
    must(finalizeSignedReply(kmerged, false, rates, p).id
        == finalizeReply(vector("multisig.request"), kmerged, false, rates, p).id, "the request's transaction")
    refused("NotTheRequest", "a copy of another transaction") { mergeSignedReplies(listOf(kfirst, rep), p) }
    val bfirst = vector("pskb_multisig.reply.abandon12")
    val bsecond = vector("pskb_multisig.reply.zoo12")
    must(!readSignedBundle(bfirst, p).complete, "one signed bundle")
    val bsigned = mergeSignedBundles(listOf(bfirst, bsecond, bfirst), p)
    must(readSignedBundle(bsigned, p).complete, "signed bundles merged")
    must(finalizeSignedBundle(bsigned, false, rates, p).id
        == finalizeBundle(vector("pskb_multisig.request"), bsigned, false, rates, p).id, "the bundle's transaction")

    // Two cosigners' replies to their request, merged into a complete one.
    val both = mergeReplies(vector("multisig.request"), listOf(kfirst, ksecond), p)
    must(readReply(vector("multisig.request"), both, p).complete, "two replies merged")
    val bothBundles = mergeBundles(vector("pskb_multisig.request"), listOf(bfirst, bsecond), p)
    must(readBundle(vector("pskb_multisig.request"), bothBundles, p).complete, "two bundles merged")

    // A reply to another request is refused by every function that takes both.
    val other = vector("pskb_multisig.request")
    val safe = String(vector("single.safe.json"))
    val safeSigned = String(vector("single.safe.signed.json"))
    refused("NotTheRequest", "another request's bundle was read") { readBundle(other, brep, p) }
    refused("NotTheRequest", "another request's bundle was finished") { finalizeBundle(other, brep, false, rates, p) }
    refused("Check(BadSignature { input: 0 })", "another request's bundle was merged") {
        mergeBundles(other, listOf(brep), p)
    }
    refused("NotTheRequest", "another request's reply was merged") {
        mergeReplies(vector("sweep.request"), listOf(rep), p)
    }
    refused("NotTheRequest", "another request's safe JSON was finished") {
        finalizeSafeJson(String(vector("multisig.safe.json")), safeSigned, false, rates, p)
    }

    // A signed message is held to the text and the address asked for, and its
    // parts are the record's.
    val record = vector("message.record")
    val signedBy = "kaspa:qqd6e65yefepe9wk0m9vuxdufxd80sphy67gwwd0vdaumzdt4tc9s3qt0lqeh"
    verifyMessageAgainst(record, "kassigner.org login", signedBy)
    refused("OtherText", "another text was taken") { verifyMessageAgainst(record, "kassigner.org logout", signedBy) }
    refused("OtherAddress", "another address was taken") {
        verifyMessageAgainst(record, "kassigner.org login", a.address(0u, 1u))
    }
    val verified = verifyMessage(record)
    must(verified.record == Record("kassigner.org login", signedBy, String(record).split("\n")[4]), "a record's parts")
    must(verified.key == "1bacea84ca721c95d67ecace19bc499a77c03726bc8739af637bcd89abaaf058", "its key")

    // A group's places, cosigner, chain and index three different numbers, as
    // rusty-kaspa's own wallet makes their addresses: the 2-of-3 of the
    // multisig vectors, written out here. `known` checks that a value is still
    // in that file, not where; the other bindings look each up by its place.
    val groups = File(vectors, "../multisig/groups.json").readText()
    fun known(value: String): String { must(groups.contains("\"$value\""), "not in groups.json: $value"); return value }
    val keys = listOf(
        "kpub2HsSgXYHwaKBsnGum6TqSMwDxSftigsAo47YMMKBNiGs48fNFdaiVN8H2yrj4yPbNxWtXDfTc7biouRN8bnMtMzydz6ddGko1eK9y5QewD9",
        "kpub2JKepGqGb3usUsEfD7JgwbFZav8Nu2z4dBZQ42hg8JUGnCbLUb9phbpZW2TQuk2DmayefGMiVzCK7EL9hPbr2K2vVzSk8SpuUwwqTLq8y14",
        "kpub2KWW4FkPpbY693iKs1QkHfEx4FnWb1Zjxnj2jJnHgeLdxZ9qTVcw6oFqesB4ESG6kkXuYnBTFbZEB6fxVH8n12pLg2VgwrRnXm27PDKhSJb",
    ).map(::known)
    val at201 = known("kaspa:pz6j0e3x6yrdnhvlkkfslv7u7rjsgez7lkvek8lqf68hpm420rf2x529yvt3q")
    val at012 = known("kaspa:pzrqcygjrln2k368ys362rsrqp3d4erq6k6xz9tvp3kavmfxks34ylldydpg4")
    val line = "multi_hd45(2,${keys.joinToString(",")})"
    val t = Group.fromDescriptor(line)
    val redeem = "52207e9755880bc1a629ecb05cd64ce2eb1c979527329084ab06bdb7c0011ed04af6" +
        "207293a97b1ba04ca6723d3bdc6b49e22bb1b022eac3645c21228331831ffa0148" +
        "20744b63efec399259e620f61eca757b8ae4379e599aa14be32a5c21504d50a65353ae"
    must(t.address(2u, 0u, 1u) == at201 && t.address(0u, 1u, 2u) == at012, "a group's addresses")
    must(t.script(2u, 0u, 1u).contentEquals(scriptOfAddress(at201)), "its script")
    must(hex(t.redeem(2u, 0u, 1u)) == redeem, "its redeem script")
    must(t.required() == 2u && t.total() == 3u && !t.paysAKey(), "its threshold")
    fun paid(request: Request, k: Int) = summary(request.bytes, p).outputs[k].address
    val tb = RequestBuilder()
    tb.spendGroup(t, 2u, 0u, 1u, entered(1, 5UL * KAS))
    tb.pay(receive0, KAS)
    tb.changeToGroup(t, 0u, 1u, 2u)
    val tr = tb.build(100UL, rates, p)
    must(hex(tr.bytes).contains(redeem), "a group's coin, by its place")
    must(paid(tr, 1) == at012, "the change to its place")
    must(tr.fee == 100UL * tr.mass && tr.mass != tr.fee, "the mass the fee is over")
    val ts = RequestBuilder()
    ts.spendAccount(a, 1u, 7u, entered(1, 5UL * KAS))
    ts.sweepToGroup(t, 2u, 0u, 1u)
    must(paid(ts.build(100UL, rates, p), 0) == at201, "a sweep to its place")

    // A group of one key, and the 1-of-1 address older releases gave its places.
    val account45 = known("kpub2JKepGqGb3usUsEfD7JgwbFZav8Nu2z4dBZQ42hg8JUGnCbLUb9phbpZW2TQuk2DmayefGMiVzCK7EL9hPbr2K2vVzSk8SpuUwwqTLq8y14")
    val older = known("kaspa:pq9vrq3zxxrc6lu9sz4qa5x73mgstnkumve3ecaspcmfd4jrydpjxcwy8q462")
    val alone = Group.fromDescriptor("multi_hd45(1,$account45)")
    must(alone.paysAKey() && alone.oneOfOneAddress(0u, 1u, 2u) == older, "a 1-of-1 address")
    val ob = RequestBuilder()
    ob.spendGroupOneOfOne(alone, 0u, 1u, 2u, entered(1, 5UL * KAS))
    ob.sweepTo(receive0)
    must(hex(ob.build(100UL, rates, p).bytes).contains(hex(scriptOfAddress(older))), "a 1-of-1 coin, by its place")

    // An account's places: change 4, which the single request pays; and the
    // hint of a `22'` coin, its record the input, the chain and the index.
    val s = summary(single, p)
    must(a.address(1u, 4u) == s.outputs[1].address, "an account's address")
    must(hex(a.script(1u, 4u)) == "20${a.publicKey(1u, 4u)}ac", "its key")
    val kcc3 = Kcc3Address.read("kaspa:pq02dzckvs0g6hhl9s9c484fv0wsd93sltwct9symfad4yw062w5y4v4mtlxa")
    val kb = RequestBuilder()
    kb.spendKcc3(kcc3, entered(1, 5UL * KAS), 1u, 7u)
    kb.sweepTo(receive0)
    must(hex(kb.build(100UL, rates, p).bytes).endsWith("46000100000007000000"), "a 22' coin's place")

    // The hints of a bundle: each key's path, with its seed's fingerprint.
    fun hinted(request: Request, hints: Hints): Pair<UInt, String> {
        val made = prepareBundle(request.bytes, hints, p)
        must(made.inputs == 1u && made.text == String(made.bytes), "one input, and its text")
        return made.signatures to String(made.text.drop(4).chunked(2).map { it.toInt(16).toByte() }.toByteArray())
    }
    fun path(fingerprint: String, at: String) = "\"keyFingerprint\":\"$fingerprint\",\"derivationPath\":\"$at\""
    val groupHints = Hints()
    groupHints.group(0u, t, 2u, 0u, 1u, listOf("01020304", "", "0a0b0c0d"))
    val (needs, groupDoc) = hinted(tb.buildBundle(100UL, rates, p), groupHints)
    must(needs == 2u, "two signatures of three keys")
    for (fingerprint in listOf("01020304", "00000000", "0a0b0c0d"))
        must(groupDoc.contains(path(fingerprint, "m/45'/111111'/0'/2/0/1")), "a group's hint, $fingerprint")
    val accountHints = Hints()
    accountHints.account(0u, a, 1u, 7u, "0a0b0c0d")
    val (_, accountDoc) = hinted(ts.buildBundle(100UL, rates, p), accountHints)
    must(accountDoc.contains(path("0a0b0c0d", "m/44'/111111'/0'/1/7")), "an account's hint")

    // Every way to finish says whether the node may hold an orphan.
    for (orphan in listOf(true, false)) {
        val finished = listOf(
            finalizeReply(single, rep, orphan, rates, p),
            finalizeSignedReply(rep, orphan, rates, p),
            finalizeSafeJson(safe, safeSigned, orphan, rates, p),
            finalizeBundle(vector("single.bundle"), brep, orphan, rates, p),
            finalizeSignedBundle(brep, orphan, rates, p),
        )
        for ((k, f) in finished.withIndex())
            must(f.submitJson.contains("\"allowOrphan\":$orphan"), "finish $k, an orphan $orphan")
        must(finished[0].computeMass == 3154UL && finished[0].storageMass == 4212UL, "the masses")
    }

    // The fields of a summary, and of a bundle's.
    must(s.totalOut == s.outputs[0].value + s.outputs[1].value && s.fee == s.totalIn - s.totalOut, "the sums")
    must(s.outpoints == listOf("01".repeat(32) + ":1", "02".repeat(32) + ":2"), "the coins spent")
    must(s.signatures == 0u && summary(rep, p).signatures == 2u, "the signatures carried")
    val bs = bundleSummary(brep, p)
    must(bs.outputs.map { it.address to it.value } == s.outputs.map { it.address to it.value }, "a bundle's outputs")
    must(bs.outpoints == s.outpoints && bs.totalIn == s.totalIn && bs.fee == s.fee && bs.signatures == 2u, "its sums")

    // What an import gives, by its kind.
    val cosigner = readImport("[73c5da0a/45'/111111'/0']$account45".toByteArray())
    must(cosigner.kind == "cosigner" && cosigner.fingerprint == "73c5da0a", "a cosigner's fingerprint")
    must(cosigner.account!!.address(0u, 1u) == Account.fromKpub(account45).address(0u, 1u), "its key")
    val described = readImport("# a group\n$line\n".toByteArray())
    must(described.kind == "descriptor" && described.descriptor == line, "a descriptor's line")
    must(described.group!!.address(2u, 0u, 1u) == at201, "its group")
    val met = readImport(kcc3.text().toByteArray())
    must(met.kind == "kcc3Address" && met.kcc3Address!!.text() == kcc3.text(), "a 22' address")
    must(readImport(record).signedMessage == verified.record, "an imported record's parts")
    must(cosigner.group == null && cosigner.descriptor == null && described.account == null &&
        described.fingerprint == null && met.account == null && met.signedMessage == null, "nothing of another kind")

    // Every field of a coin, of the node's state and of its fee rates; where
    // the vectors hold the same number in two of them, one is changed first.
    val json = Node("json")
    fun told(name: String, from: String, to: String): Answer {
        val reply = File(vectors, "../node/$name").readText()
        must(reply.contains(from), "$name has $from")
        return json.read(reply.replace(from, to).toByteArray())
    }
    val coins = told("utxos.reply.json", "\"scriptPublicKey\":\"00002121", "\"scriptPublicKey\":\"00012121").utxos!!
    must(coins[0].transactionId == "01".repeat(32) && coins[0].amount == 123_456_789UL, "the coin")
    must(coins.take(3).map { it.index } == listOf(1u, 2u, 3u), "its place")
    must(coins.take(2).map { it.scriptVersion.toInt() } == listOf(1, 0), "its script's version")
    must(coins.take(2).map { hex(it.script) } == listOf("21".repeat(34), "22".repeat(34)), "its script")
    must(coins.take(3).map { it.blockDaaScore } == listOf(1001UL, 1002UL, 1003UL), "its score")
    must(coins.take(3).map { it.isCoinbase } == listOf(false, false, true), "a coinbase's")
    must(coins.take(2).map { it.covenantId } == listOf(null, "c0".repeat(32)), "its covenant")
    val spent = utxoCoin(coins[1])
    must(spent == Coin("02".repeat(32), 2u, ULong.MAX_VALUE, 1002UL, false, "c0".repeat(32)), "all in its coin")
    val state = told("server_info.reply.json", "\"rpcApiRevision\":1", "\"rpcApiRevision\":9").serverInfo!!
    must(state == ServerInfo(1u, 9u, "2.3.0", "mainnet", true, false, 475_165_565UL), "the node's state")
    val rated = json.read(File(vectors, "../node/fee_estimate.reply.json").readBytes()).feeEstimate!!
    must(rated.priority == Bucket(1.0000001, 0.004, 2UL), "a rate and its time")
    must(rated.normal[1].estimatedSeconds == 12.25 && rated.normal[1].feeRate == 1UL, "the next")

    // A covenant's coins, in pages: the cursor of one answer is the next
    // request's.
    for (encoding in listOf("borsh", "json")) {
        val node = Node(encoding)
        fun of(name: String) = File(vectors, "../node/$name.$encoding").readBytes()
        val covenants = listOf("c0".repeat(32), "c1".repeat(32))
        val kept = listOf(ByteArray(34) { 0x21 })
        val page = node.read(of("covenant_utxos.reply"))
        must(page.utxos!!.size == 6 && page.missingIndex == null, "a page, $encoding")
        must(node.getUtxosByCovenantIds(7u, covenants, kept, 1001UL, ULong.MAX_VALUE, page.nextCursor, 250u)
            .contentEquals(of("covenant_utxos.request")), "the next page, $encoding")
        must(node.read(of("covenant_utxos_last.reply")).nextCursor == null, "the last page, $encoding")
        val empty = node.read(of("covenant_utxos_empty.reply"))
        must(empty.utxos!!.isEmpty() && empty.missingIndex == null && empty.nextCursor == page.nextCursor,
            "an empty page, $encoding")
        val lacks = node.read(of("covenant_utxos_no_index.error"))
        must(lacks.missingIndex == "covenant" && lacks.utxos == null, "no covenant index, $encoding")
        must(node.read(of("covenant_utxos_no_utxoindex.error")).missingIndex == "utxo", "no UTXO index, $encoding")
        refused("TooLong", "a budget no node takes") { node.getUtxosByCovenantIds(7u, covenants, listOf(), budget = 5001u) }
    }
    // An answer made by hand, as before this call.
    val old = Answer(1u, "reply", null, null, null, null, null, null)
    must(old.nextCursor == null && old.missingIndex == null, "the new fields are none")
}
