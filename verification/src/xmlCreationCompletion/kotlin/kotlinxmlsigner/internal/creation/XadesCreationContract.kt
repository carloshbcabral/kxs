package kotlinxmlsigner.internal.creation

import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesSignatureCreation
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.CreationOperations
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.xades.XadesCreationPreparation
import kotlinxmlsigner.internal.xades.XadesCreationProfile
import kotlinxmlsigner.internal.xades.XadesCreationProperties
import kotlinxmlsigner.internal.xades.XadesCreationReadback
import kotlinxmlsigner.internal.xades.XadesIssuerSerial
import kotlinxmlsigner.internal.xades.XadesReferences
import kotlinxmlsigner.internal.xades.XadesSignatureTree
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xmlwork.XmlPhase
import kotlinxmlsigner.internal.xmlwork.XmlWorkBudget
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame
import kotlinxmlsigner.internal.xmlwork.XmlWorkPolicy

private const val PAYLOAD = """<item Id="one">value</item>"""
private const val SOURCE = """<doc>$PAYLOAD<item Id="two">other</item></doc>"""
private const val CLAIMS = 20
private const val CERTIFICATE = "AQID"
private val signature = byteArrayOf(7, 8, 9)
private val bindingFailure = SignatureRejection.SIGNATURE_PROCESSING_FAILURE

private fun target(index: Int) =
    XmlSameDocumentReferenceTarget(
        "#one",
        XmlElementLocation(listOf(index), XmlExpandedName("", "item"), XmlExpandedName("", "doc")),
    )

private val references = XadesReferences(target(0), "sig", "props", "data", "properties")

/** Observe the bytes at the operation boundary without implementing cryptographic primitives. */
private class XadesProbe(
    val profile: XadesCreationProfile,
    maximum: Int,
    maxIds: Int = CLAIMS,
    private val stop: Int = -1,
    private val mime: String = "application/xml",
    private val longDescription: Boolean = false,
) : CreationOperations<Unit> {
    private val limits =
        SignatureVerificationOptions(
            XmlLimits(),
            XmlSignatureReferenceLimits(maxIdClaims = maxIds),
            XmlSignatureLimits(maxCanonicalBytes = maximum),
            XmlSignatureReceiptLimits(),
            XmlSignatureRsaPolicy(),
        )
    private val policy = XmlIdPolicy(listOf(XmlIdRegistration("", "Id")))
    private var sinceMatch = 0
    var checkpoints = 0
    val cancelled = CancellationException("Stop before returning the receipt")
    private val work =
        XmlSelectionWork(limits.reference) {
            sinceMatch++
            checkpoints++
            if (checkpoints == stop) throw cancelled
        }
    private val documents = CreationDocumentSupport(limits.xml, limits.signature, policy, work)
    private val digested = mutableListOf<ByteArray>()
    private var signed = byteArrayOf()
    private var matches = 0
    var accept = true
    val events = mutableListOf<String>()
    val capacity: Int
        get() = 3 * (signed.size + digested.sumOf { it.size })

    override fun digest(canonicalBytes: ByteArray): ByteArray {
        events.add("digest")
        digested.add(canonicalBytes.copyOf())
        return ByteArray(32) { digested.size.toByte() }
    }

    override fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean {
        sinceMatch = 0
        events.add("match")
        val index = matches++ % 2
        check(digested[index].contentEquals(canonicalBytes))
        check(expected.contentEquals(ByteArray(32) { (index + 1).toByte() }))
        return true
    }

    override fun verify(
        key: Unit,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean {
        events.add("verify")
        check(signedInfo.contentEquals(signed) && signatureValue.contentEquals(signature))
        check(method == SignatureMethod.RSA_SHA256)
        return accept
    }

    private fun tree(
        expected: XadesReferences = references,
        certificate: String = CERTIFICATE,
        propertyTarget: String = references.signature,
    ): XadesSignatureTree {
        var issuers = 0
        val properties =
            XadesCreationProperties(
                    references.copy(signature = propertyTarget),
                    profile,
                    ByteArray(32),
                ) {
                    issuers++
                    XadesIssuerSerial("CN=Example", "42")
                }
                .element(time = "2026-12-01T12:00:00Z", mimeType = mime)
        check(issuers == if (profile == XadesCreationProfile.CLASSIC_BES) 1 else 0)
        val fields = if (longDescription) withOversizedDescription(properties) else properties
        return XadesSignatureTree(expected, fields, certificate, SignatureMethod.RSA_SHA256)
    }

    fun create(propertyTarget: String = references.signature): XmlXadesSignatureCreation.Created {
        val source = XmlSnapshot.prepare(SOURCE, idPolicy = policy, work = work)
        val result =
            XadesCreationPreparation(tree(propertyTarget = propertyTarget), documents, limits, work)
                .complete(
                    source,
                    Unit,
                    signature.size,
                    this,
                ) { info ->
                    events.add("sign")
                    signed = info.copyOf()
                    signature.copyOf()
                }
        check(work.processedIdClaims == CLAIMS)
        check(events == listOf("digest", "digest", "sign", "verify", "match", "match"))
        check(digested[0].decodeToString() == PAYLOAD)
        val properties = digested[1].decodeToString()
        check("""ObjectReference="#data"""" in properties)
        check("<kxsx:${profile.certificateProperty}>" in properties)
        val classic = profile == XadesCreationProfile.CLASSIC_BES
        check(("IssuerSerial" in properties) == classic)
        if (classic) check("CN=Example" in properties && ">42<" in properties)
        checkCopies(digested[0], result::payloadCanonicalBytes)
        checkCopies(digested[1], result::signedPropertiesCanonicalBytes)
        checkCopies(signed, result::signedInfoCanonicalBytes)
        return result
    }

    fun checkBindings(xml: String) {
        val afterCompletion = sinceMatch
        fun replay(
            expected: XadesSignatureTree,
            input: String = xml,
            rejection: SignatureRejection? = bindingFailure,
            wrongTarget: Boolean = false,
        ) {
            val frame = XmlWorkFrame(XmlWorkBudget(XmlWorkPolicy.defaults), XmlPhase.BASE)
            val replayWork = XmlSelectionWork(limits.reference, { sinceMatch++ }, frame)
            val documents =
                CreationDocumentSupport(limits.xml, limits.signature, policy, replayWork)
            val crypto = CreationCanonicalBudget(2 * (capacity / 3), this, replayWork.checkpoint)
            var visits = 0
            documents.verifyFinal(input, Unit, crypto, expectedReferenceCount = 2) {
                snapshot,
                result ->
                visits++
                val readback = XadesCreationReadback(documents, limits, replayWork)
                if (rejection == null) {
                    val receipt = readback.read(input, result, snapshot, expected, crypto)
                    check(receipt.xml == xml && crypto.remainingBytes == 0)
                    // Completion must issue exactly one more checkpoint after the verified read.
                    check(afterCompletion == sinceMatch + 1)
                    checkVerifiedProperties(
                        profile = XmlXadesProfile.valueOf(profile.name),
                        snapshot = snapshot,
                        work = replayWork,
                        result = result,
                        oversizedMime = mime.length > 255,
                        oversizedDescription = longDescription,
                    )
                } else {
                    if (wrongTarget) {
                        checkWrongTarget(
                            XmlXadesProfile.valueOf(profile.name),
                            snapshot,
                            replayWork,
                            result,
                        )
                    }
                    expect(rejection) {
                        readback.read(input, result, snapshot, expected, crypto)
                    }
                }
            }
            check(visits == 1)
        }
        replay(tree(), rejection = null)
        if (mime.length >= 255) return
        replay(tree(certificate = "BQID"))
        replay(tree(certificate = "AQI"), rejection = SignatureRejection.VALUE_LIMIT)
        val nested =
            xml.replace(">AQID</kxsds:X509Certificate>", "><child/></kxsds:X509Certificate>")
        check(nested != xml)
        replay(tree(), nested, SignatureRejection.STRUCTURE)
        val misdirected = xml.replace("""Target="#sig"""", """Target="#bad"""")
        check(misdirected != xml)
        replay(tree(), misdirected, wrongTarget = true)
        replay(tree(references.copy(dataReference = "another")))
        replay(tree(references.copy(propertiesReference = "other")))
        replay(tree(references.copy(payload = target(1))))
    }
}

private fun checkCopies(expected: ByteArray, read: () -> ByteArray) {
    val first = read()
    check(first.isNotEmpty() && first.contentEquals(expected))
    first[0] = (first[0] + 1).toByte()
    check(read().contentEquals(expected))
}

private fun expect(reason: SignatureRejection, action: () -> Unit) {
    try {
        action()
        error("Expected $reason")
    } catch (failure: SignatureOperationException) {
        check(failure.reason == reason)
    }
}

private fun checkProfile(profile: XadesCreationProfile) {
    val measured = XadesProbe(profile, 16384)
    val original = measured.create()
    val capacity = measured.capacity
    val exact = XadesProbe(profile, capacity)
    val created = exact.create()
    check(created.xml == original.xml)
    val beforeSign = listOf("digest", "digest")
    for (ids in listOf(CLAIMS, CLAIMS - 1)) {
        val short = XadesProbe(profile, capacity - 1, ids)
        expect(SignatureRejection.CANONICAL_BYTES_LIMIT) { short.create() }
        check(short.events == beforeSign)
    }
    val short = XadesProbe(profile, capacity, CLAIMS - 1)
    try {
        short.create()
        error("ID preflight did not run")
    } catch (failure: XmlReferenceException) {
        check(failure.reason == XmlReferenceRejection.ID_LIMIT && short.events == beforeSign)
    }
    val badSignature = XadesProbe(profile, capacity)
    badSignature.accept = false
    expect(bindingFailure) { badSignature.create() }
    check(badSignature.events == beforeSign + listOf("sign", "verify"))
    expect(bindingFailure) { XadesProbe(profile, capacity).create(propertyTarget = "bad") }
    val interrupted = XadesProbe(profile, capacity, stop = exact.checkpoints)
    try {
        interrupted.create()
        error("Receipt escaped cancellation")
    } catch (signal: CancellationException) {
        check(signal === interrupted.cancelled && interrupted.events == exact.events)
    }
    exact.checkBindings(created.xml)
    for (length in 255..256) {
        val probe = XadesProbe(profile, 16384, mime = "x/" + "a".repeat(length - 2))
        probe.checkBindings(probe.create().xml)
    }
    val combined = XadesProbe(profile, 32768, mime = "x".repeat(256), longDescription = true)
    combined.checkBindings(combined.create().xml)
    println("XAdES $profile bytes=$capacity ids=$CLAIMS")
}

internal fun checkXadesPreparation() {
    for (profile in XadesCreationProfile.entries) checkProfile(profile)
}
