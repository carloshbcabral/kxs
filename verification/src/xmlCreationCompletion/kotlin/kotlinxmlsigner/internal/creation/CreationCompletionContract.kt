package kotlinxmlsigner.internal.creation

import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.c14n.CanonicalOutputLimitExceeded
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.CreationOperations
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlIdRegistration

private const val FIRST = """<a Id="one">first</a>"""
private const val SECOND = """<b Id="two">next</b>"""
private const val SOURCE = "<doc>$FIRST$SECOND</doc>"
private val policy = XmlIdPolicy(listOf(XmlIdRegistration("", "Id")))
private val method =
    checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE))
private val failure = SignatureRejection.SIGNATURE_PROCESSING_FAILURE
private val limit = SignatureRejection.CANONICAL_BYTES_LIMIT

private object Key

private enum class Fault {
    NONE,
    SIGN,
    WRONG_SIGNATURE,
    WRONG_DIGEST,
    NO_SIGNATURE,
    WRONG_COUNT,
    PROFILE,
    CANCEL_SIGN,
    CANCEL_AFTER_PROFILE,
}

/** Observe bytes and operation order without supplying a cryptographic implementation. */
private class Fixture(
    maximum: Int,
    private val fault: Fault = Fault.NONE,
    output: Int = 8192,
) : CreationOperations<Key> {
    private val signal = CancellationException("Creation cancelled")
    private var cancelled = false
    private val work = XmlSelectionWork(XmlReferenceLimits()) { if (cancelled) throw signal }
    private val limits = SignatureOperationLimits(maxCanonicalBytes = maximum)
    private val documents =
        CreationDocumentSupport(XmlLimits(maxOutputBytes = output), limits, policy, work)
    private val budget = CreationCanonicalBudget(maximum, this, work.checkpoint)
    private val source = XmlSnapshot.prepare(SOURCE, idPolicy = policy, work = work)
    private val canonical = SignatureCanonicalWork(limits, output, work)
    private val references = mutableListOf<ByteArray>()
    private val signature = byteArrayOf(1, 2, 3)
    private var signed = byteArrayOf()
    private var matched = 0
    val digestCount: Int
        get() = references.size

    val events = mutableListOf<String>()
    val remaining: Int
        get() = budget.remainingBytes

    override fun digest(canonicalBytes: ByteArray): ByteArray {
        references.add(canonicalBytes.copyOf())
        return ByteArray(32) { references.size.toByte() }
    }

    override fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean {
        events.add("digest")
        val index = matched++ % references.size
        check(references[index].contentEquals(canonicalBytes))
        check(expected.contentEquals(ByteArray(32) { (index + 1).toByte() }))
        return fault != Fault.WRONG_DIGEST
    }

    override fun verify(
        key: Key,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean {
        events.add("verify")
        check(key === Key && method == SignatureMethod.RSA_SHA256)
        check(signature.contentEquals(signatureValue))
        check(signedInfo.contentEquals(signed))
        return fault != Fault.WRONG_SIGNATURE
    }

    private fun sign(bytes: ByteArray): ByteArray {
        events.add("sign")
        check(bytes.isNotEmpty())
        signed = bytes.copyOf()
        if (fault == Fault.SIGN) rejectSignature(SignatureRejection.PROVIDER_FAILURE)
        if (fault == Fault.CANCEL_SIGN) throw signal
        return signature
    }

    private fun reference(uri: String, expected: String): ByteArray {
        val selected = XmlReferenceSelection.resolve(source, true, uri, work)
        val bytes = canonical.write(selected, method, isSignedInfo = false)
        check(bytes.decodeToString() == expected)
        return budget.digest(bytes)
    }

    fun create(multiple: Boolean = false): String {
        val place: (ByteArray) -> XmlDocument
        if (multiple) {
            val builder =
                SameDocumentSignatureTree(method, SignatureMethod.RSA_SHA256, work.checkpoint)
            val digests =
                listOf(
                    SameDocumentReferenceDigest("#one", reference("#one", FIRST)),
                    SameDocumentReferenceDigest("#two", reference("#two", SECOND)),
                )
            place = { value -> builder.append(source, digests, value) }
        } else {
            val builder =
                CreationSignatureTree(
                    method,
                    method,
                    "",
                    SignatureMethod.RSA_SHA256,
                    work.checkpoint,
                )
            val digest = reference("", SOURCE)
            place = { value -> builder.place(source, digest, value, null) }
        }
        val unsigned = documents.snapshot(place(ByteArray(signature.size)))
        val input =
            CreationSigningInput(
                unsigned = unsigned,
                canonical = canonical,
                method = method,
                referenceBytes = references.sumOf { it.size.toLong() },
                crypto = budget,
                referenceCount =
                    if (fault == Fault.WRONG_COUNT) references.size + 1 else references.size,
            )
        return documents.complete(
            input = input,
            publicKey = Key,
            sign = ::sign,
            finalDocument = { value ->
                events.add("place")
                if (fault == Fault.NO_SIGNATURE) source.document else place(value)
            },
            validateFinal = { final, result ->
                events.add("profile")
                check(final !== unsigned && result.integrityState == SignatureCheckState.VALID)
                check(result.references.size == references.size)
                check(documents.serialize(final.document).contains(">AQID<"))
                if (fault == Fault.PROFILE) rejectSignature(SignatureRejection.STRUCTURE)
                if (fault == Fault.CANCEL_AFTER_PROFILE) cancelled = true
            },
        )
    }

    fun sameDocument(prepend: Boolean): Pair<String, Int> {
        val preparation =
            SameDocumentPreparation(
                xmlLimits = XmlLimits(),
                operationLimits = limits,
                idPolicy = policy,
                work = work,
            )
        val targets = listOf(target("two", "b", 1), target("one", "a", 0))
        val inputs = verificationInputs(work)
        val selection =
            if (prepend) {
                val xml = """<doc>$FIRST$SECOND<security Id="slot"><existing/></security></doc>"""
                preparation.selected(xml) { snapshot ->
                    val ordered =
                        SameDocumentTargetSelection(snapshot, work, inputs).resolve(targets)
                    SameDocumentCreationPlan(ordered, checkNotNull(snapshot.findId("slot")))
                }
            } else {
                preparation.direct(SOURCE, targets, inputs)
            }
        val prepared =
            preparation.prepare(
                selection = selection,
                signatureMethod = SignatureMethod.RSA_SHA256,
                signatureWidth = signature.size,
                operations = this,
            )
        check(references.map { it.decodeToString() } == listOf(SECOND, FIRST))
        val input = prepared.input
        check(
            input.referenceCount == 2 &&
                input.referenceBytes == (FIRST.length + SECOND.length).toLong(),
        )
        val xml =
            preparation.documents.complete(
                input = input,
                publicKey = Key,
                sign = ::sign,
                finalDocument = prepared.place,
            )
        return xml to (limits.maxCanonicalBytes - input.crypto.remainingBytes)
    }

    fun replay(xml: String) {
        documents.verifyFinal(xml, Key, budget)
    }

    fun expectCancellation() {
        try {
            create()
            error("Returned XML after cancellation")
        } catch (caught: CancellationException) {
            check(caught === signal)
        }
    }
}

private fun rejected(reason: SignatureRejection, run: () -> Unit) {
    try {
        run()
        error("Missing rejection $reason")
    } catch (caught: SignatureOperationException) {
        check(caught.reason == reason)
    }
}

private fun checkBudgets(multiple: Boolean): Int {
    val sample = Fixture(8192)
    val xml = sample.create(multiple)
    val bytes = 8192 - sample.remaining
    val exact = Fixture(bytes, output = xml.encodeToByteArray().size)
    check(exact.create(multiple) == xml && exact.remaining == 0)
    val digests = if (multiple) 2 else 1
    check(
        exact.events == listOf("sign", "place", "verify") + List(digests) { "digest" } + "profile",
    )
    check(bytes % 2 == 0)
    val short = Fixture(bytes - 1)
    rejected(limit) { short.create(multiple) }
    check(short.events.isEmpty() && short.remaining == bytes / 2 - 1)
    val narrow = Fixture(bytes, output = xml.encodeToByteArray().size - 1)
    try {
        narrow.create(multiple)
        error("Output limit ignored")
    } catch (_: CanonicalOutputLimitExceeded) {
        check(narrow.events.isEmpty())
    }
    return bytes
}

private fun checkReplay(bytes: Int) {
    val exact = Fixture(bytes + bytes / 2)
    val xml = exact.create()
    val compact = xml.replace("></kxsds:DigestMethod>", "/>")
    check(compact != xml)
    exact.replay(compact)
    check(exact.remaining == 0 && exact.events.takeLast(2) == listOf("verify", "digest"))
    val short = Fixture(bytes + bytes / 2 - 1)
    check(short.create() == xml)
    rejected(failure) { short.replay(compact) }
    check(short.events.last() == "verify")
}

private fun checkFaults() {
    val signed = listOf("sign")
    val placed = signed + "place"
    val verified = placed + "verify"
    val checked = verified + "digest"
    val validated = checked + "profile"
    fun expect(fault: Fault, reason: SignatureRejection, trace: List<String>) {
        val fixture = Fixture(8192, fault)
        rejected(reason) { fixture.create() }
        check(fixture.events == trace)
    }
    expect(Fault.SIGN, SignatureRejection.PROVIDER_FAILURE, signed)
    expect(Fault.NO_SIGNATURE, SignatureRejection.SIGNATURE_SELECTION, placed)
    expect(Fault.WRONG_SIGNATURE, failure, verified)
    expect(Fault.WRONG_DIGEST, failure, checked)
    expect(Fault.WRONG_COUNT, failure, checked)
    expect(Fault.PROFILE, SignatureRejection.STRUCTURE, validated)
    for (fault in listOf(Fault.CANCEL_SIGN, Fault.CANCEL_AFTER_PROFILE)) {
        val fixture = Fixture(8192, fault)
        fixture.expectCancellation()
        check(fixture.events == if (fault == Fault.CANCEL_SIGN) signed else validated)
    }
}

private fun checkManifest() {
    val ds = SignatureAlgorithms.NAMESPACE
    val digest = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    fun ref(id: String): String =
        """<Reference URI="#$id"><DigestMethod Algorithm="${SignatureAlgorithms.SHA256}"/><DigestValue>$digest</DigestValue></Reference>"""
    val info =
        """<CanonicalizationMethod Algorithm="${SignatureAlgorithms.C14N10}"/><SignatureMethod Algorithm="${SignatureAlgorithms.RSA_SHA256}"/>"""
    val roots = listOf("#one", "#left", "#right")
    val children = listOf("#inner", "#two", "#inner", "#two")
    val visits = roots + children
    val declarations =
        listOf("left", "right").joinToString("") { id ->
            """<Manifest Id="$id">${ref("inner")}</Manifest>"""
        } + """<Manifest Id="inner">${ref("two")}</Manifest>"""
    val xml =
        """<Signature xmlns="$ds"><SignedInfo>$info${ref("one")}${ref("left")}${ref("right")}</SignedInfo><SignatureValue>AQID</SignatureValue><Object Id="one">a</Object><Object Id="two">b</Object><Object>$declarations</Object></Signature>"""
    fun read(
        direct: List<String> = roots,
        nested: List<String> = children,
        rejectChild: Boolean = false,
    ) {
        val work = XmlSelectionWork(XmlReferenceLimits()) {}
        val limits = SignatureOperationLimits()
        var seen = 0
        val operations =
            object : CreationOperations<Key> {
                override fun digest(canonicalBytes: ByteArray): ByteArray =
                    error("Unexpected generation")

                override fun verify(
                    key: Key,
                    signedInfo: ByteArray,
                    signatureValue: ByteArray,
                    method: SignatureMethod,
                ): Boolean = key === Key && method == SignatureMethod.RSA_SHA256

                override fun matchesDigest(
                    canonicalBytes: ByteArray,
                    expected: ByteArray,
                ): Boolean {
                    val id = visits[seen++].removePrefix("#")
                    check(canonicalBytes.decodeToString().contains("Id=\"$id\""))
                    check(expected.contentEquals(ByteArray(32) { it.toByte() }))
                    return !(rejectChild && seen == visits.size)
                }
            }
        CreationDocumentSupport(XmlLimits(), limits, policy, work)
            .verifyManifestFinal(
                serialized = xml,
                publicKey = Key,
                crypto =
                    CreationCanonicalBudget(limits.maxCanonicalBytes, operations, work.checkpoint),
                manifestLimits =
                    XmlSignatureManifestLimits(maxDepth = 2, maxReferences = children.size),
                expected = ManifestReferenceOrder(directUris = direct, childUris = nested),
            )
        check(seen == visits.size)
    }
    read()
    rejected(failure) { read(direct = roots.reversed()) }
    rejected(failure) { read(nested = children.sorted()) }
    rejected(failure) { read(rejectChild = true) }
}

private fun Fixture.envelope(
    limits: SignatureOperationLimits = SignatureOperationLimits(),
    ids: XmlIdPolicy = policy,
) =
    EnvelopePreparation(
        xmlLimits = XmlLimits(),
        operationLimits = limits,
        idPolicy = ids,
        work = XmlSelectionWork(XmlReferenceLimits()) {},
        signatureMethod = SignatureMethod.RSA_SHA256,
        operations = this,
    )

private fun checkEnvelopeAdmission() {
    val fixture = Fixture(8192)
    val limits = SignatureOperationLimits(maxDigestLexicalCharacters = 44)
    val invalid = "<"
    fun referenceFailure(reason: XmlReferenceRejection, run: () -> Unit) {
        try {
            run()
            error("Missing rejection $reason")
        } catch (failure: XmlReferenceException) {
            check(failure.reason == reason)
        }
    }
    val noWidth = { error("Premature width check") }
    val none = fixture.envelope(limits.copy(maxReferences = 0, maxTransformsPerReference = 0))
    rejected(SignatureRejection.REFERENCE_COUNT_LIMIT) { none.admitEnveloped(invalid) }
    rejected(SignatureRejection.REFERENCE_COUNT_LIMIT) { none.enveloping(invalid, ":", noWidth) }
    rejected(SignatureRejection.TRANSFORM_COUNT_LIMIT) {
        fixture
            .envelope(limits.copy(maxTransformsPerReference = 0))
            .enveloping(invalid, ":", noWidth)
    }
    val one = fixture.envelope(limits.copy(maxTransformsPerReference = 1))
    rejected(SignatureRejection.TRANSFORM_COUNT_LIMIT) { one.admitEnveloped(invalid) }
    val missing = fixture.envelope(limits, XmlIdPolicy())
    referenceFailure(XmlReferenceRejection.INVALID_ID) { missing.enveloping(invalid, ":", noWidth) }
    referenceFailure(XmlReferenceRejection.UNRESOLVED_REFERENCE) {
        missing.enveloping(invalid, "obj", noWidth)
    }
    val short = fixture.envelope(limits.copy(maxDigestLexicalCharacters = 43))
    val signed = """<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"/>"""
    rejected(SignatureRejection.SIGNATURE_SELECTION) { short.admitEnveloped(signed) }
    rejected(SignatureRejection.SIGNATURE_SELECTION) { short.enveloping(signed, "obj", noWidth) }
    rejected(SignatureRejection.VALUE_LIMIT) { short.admitEnveloped(SOURCE) }
    rejected(SignatureRejection.VALUE_LIMIT) { short.enveloping(SOURCE, "obj", noWidth) }
    var widths = 0
    referenceFailure(XmlReferenceRejection.DUPLICATE_ID) {
        one.enveloping(SOURCE, "one") {
            widths++
            3
        }
    }
    check(widths == 1 && fixture.digestCount == 0)
    val prepared =
        one.enveloping(SOURCE, "obj") {
            widths++
            3
        }
    check(widths == 2 && fixture.digestCount == 1)
    val xml = one.documents.serialize(prepared.place(byteArrayOf(1, 2, 3)))
    check(xml.contains("""URI="#obj"""") && xml.contains("""Id="obj">$SOURCE"""))
}

private fun checkEnvelopePlacement() {
    val fixture = Fixture(8192)
    val preparation = fixture.envelope()
    val signedInfo = checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.C14N10))
    val prepared =
        preparation.enveloped(
            source = preparation.admitEnveloped(SOURCE),
            placeholderWidth = 3,
            methods = EnvelopedCanonicalization(signedInfo = signedInfo, reference = method),
            target = EnvelopedCreationTarget(uri = "#two", insertion = 1),
        )
    val xml = preparation.documents.serialize(prepared.place(byteArrayOf(1, 2, 3)))
    check(
        xml.startsWith("<doc>$FIRST<kxsds:Signature") &&
            xml.endsWith("</kxsds:Signature>$SECOND</doc>"),
    )
    check(xml.contains("""URI="#two"""") && fixture.digestCount == 1)
    check(
        prepared.input.method == signedInfo &&
            prepared.input.referenceBytes == SECOND.length.toLong(),
    )
}

private fun verificationInputs(work: XmlSelectionWork) =
    SignatureVerificationInputs(
        SignatureVerificationOptions(
            xml = XmlLimits(),
            reference = XmlSignatureReferenceLimits(),
            signature = XmlSignatureLimits(),
            receipt = XmlSignatureReceiptLimits(),
            rsa = XmlSignatureRsaPolicy(),
        ),
        work,
    )

private fun target(id: String, name: String, ordinal: Int) =
    XmlSameDocumentReferenceTarget(
        "#$id",
        XmlElementLocation(listOf(ordinal), XmlExpandedName("", name), XmlExpandedName("", "doc")),
    )

private fun checkDirectAdmission() {
    val work = XmlSelectionWork(XmlReferenceLimits()) {}
    fun prepare(limits: SignatureOperationLimits) =
        SameDocumentPreparation(
            xmlLimits = XmlLimits(),
            operationLimits = limits,
            idPolicy = policy,
            work = work,
        )
    val inputs = verificationInputs(work)
    val first = target("one", "a", 0)
    val targets = listOf(first, target("two", "b", 1))
    val limits =
        SignatureOperationLimits(
            maxReferences = 1,
            maxTransformsPerReference = 0,
            maxDigestLexicalCharacters = 43,
        )
    rejected(SignatureRejection.REFERENCE_COUNT_LIMIT) {
        prepare(limits).direct("<", targets, inputs)
    }
    rejected(SignatureRejection.REFERENCE_COUNT_LIMIT) {
        prepare(limits).direct("<", emptyList(), inputs)
    }
    rejected(SignatureRejection.TRANSFORM_COUNT_LIMIT) {
        prepare(limits).direct("<", listOf(first), inputs)
    }
    rejected(SignatureRejection.VALUE_LIMIT) {
        prepare(limits.copy(maxTransformsPerReference = 1)).direct("<", listOf(first), inputs)
    }
    var selected = false
    rejected(SignatureRejection.REFERENCE_COUNT_LIMIT) {
        prepare(limits).selected(SOURCE) {
            selected = true
            SameDocumentCreationPlan(emptyList(), null)
        }
    }
    check(selected)
    rejected(SignatureRejection.SIGNATURE_SELECTION) {
        prepare(limits).selected("""<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"/>""") {
            error("Selected an already signed input")
        }
    }
    val valid = prepare(SignatureOperationLimits())
    try {
        valid.direct(SOURCE, listOf(target("one", "b", 1)), inputs)
        error("Mismatched location accepted")
    } catch (e: XmlReferenceException) {
        check(e.reason == XmlReferenceRejection.LOCATION_MISMATCH)
    }
}

private fun checkSameDocumentPreparation() {
    for (prepend in listOf(false, true)) {
        val measured = Fixture(8192).sameDocument(prepend)
        val exact = Fixture(measured.second)
        val repeated = exact.sameDocument(prepend)
        check(repeated == measured && exact.events == listOf("sign", "verify", "digest", "digest"))
        val xml = repeated.first
        check(xml.indexOf("""URI="#two"""") in 1 until xml.indexOf("""URI="#one""""))
        if (prepend) {
            check(xml.contains("""<security Id="slot"><kxsds:Signature"""))
            check(xml.contains("</kxsds:Signature><existing></existing></security>"))
        } else {
            check(xml.startsWith("<doc>$FIRST$SECOND<kxsds:Signature"))
            check(xml.endsWith("</kxsds:Signature></doc>"))
        }
        val short = Fixture(measured.second - 1)
        rejected(limit) { short.sameDocument(prepend) }
        check(short.events.isEmpty() && short.digestCount == 2)
    }
}

public fun main() {
    checkXadesPreparation()
    checkSemanticFields()
    checkDirectAdmission()
    checkSameDocumentPreparation()
    checkEnvelopeAdmission()
    checkEnvelopePlacement()
    val single = checkBudgets(multiple = false)
    val multi = checkBudgets(multiple = true)
    checkReplay(single)
    checkFaults()
    checkManifest()
    println("Checked creation and readback with synthetic keys, single=$single, multi=$multi.")
}
