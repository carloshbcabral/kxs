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
private const val DEFAULT_TIME = "2026-12-01T12:00:00Z"
private const val MIME_LIMIT = 255
private const val DIGEST_BYTES = 32
private const val DIGEST_EVENT = "digest"
private const val MATCH_EVENT = "match"
private const val VERIFY_EVENT = "verify"
private const val CERTIFICATE = "AQID"
private val signature = byteArrayOf(7, 8, 9)
private val bindingFailure = SignatureRejection.SIGNATURE_PROCESSING_FAILURE

private fun target(index: Int) =
    XmlSameDocumentReferenceTarget(
        "#one",
        XmlElementLocation(
            elementPath = listOf(index),
            expectedName = XmlExpandedName(namespaceUri = "", localName = "item"),
            expectedParentName = XmlExpandedName(namespaceUri = "", localName = "doc"),
        ),
    )

private val references =
    XadesReferences(
        payload = target(0),
        signature = "sig",
        signedProperties = "props",
        dataReference = "data",
        propertiesReference = "properties",
    )

/** Observe the bytes at the operation boundary without implementing cryptographic primitives. */
private class XadesProbe(
    val profile: XadesCreationProfile,
    maximum: Int,
    maxIds: Int = CLAIMS,
    private val stop: Int = -1,
    private val mime: String = "application/xml",
    private val hasLongDescription: Boolean = false,
) : CreationOperations<Unit> {
    private val limits =
        SignatureVerificationOptions(
            xml = XmlLimits(),
            reference = XmlSignatureReferenceLimits(maxIdClaims = maxIds),
            signature = XmlSignatureLimits(maxCanonicalBytes = maximum),
            receipt = XmlSignatureReceiptLimits(),
            rsa = XmlSignatureRsaPolicy(),
        )
    private val policy = XmlIdPolicy(listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")))
    private var sinceMatch = 0
    var checkpoints = 0
    val cancelled = CancellationException("Stop before returning the receipt")
    private val work =
        XmlSelectionWork(limits.reference) {
            sinceMatch++
            checkpoints++
            if (checkpoints == stop) throw cancelled
        }
    private val documents =
        CreationDocumentSupport(
            xmlLimits = limits.xml,
            operationLimits = limits.signature,
            idPolicy = policy,
            work = work,
        )
    private val digested = mutableListOf<ByteArray>()
    private var signed = byteArrayOf()
    private var matches = 0
    var isSignatureValid = true
    val events = mutableListOf<String>()
    val capacity: Int
        get() = 3 * (signed.size + digested.sumOf { it.size })

    override fun digest(canonicalBytes: ByteArray): ByteArray {
        events.add(DIGEST_EVENT)
        digested.add(canonicalBytes.copyOf())
        return ByteArray(DIGEST_BYTES) { digested.size.toByte() }
    }

    override fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean {
        sinceMatch = 0
        events.add(MATCH_EVENT)
        val index = matches++ % 2
        check(digested[index].contentEquals(canonicalBytes))
        check(expected.contentEquals(ByteArray(DIGEST_BYTES) { (index + 1).toByte() }))
        return true
    }

    override fun verify(
        key: Unit,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean {
        events.add(VERIFY_EVENT)
        check(signedInfo.contentEquals(signed) && signatureValue.contentEquals(signature))
        check(method == SignatureMethod.RSA_SHA256)
        return isSignatureValid
    }

    private fun tree(
        expected: XadesReferences = references,
        certificate: String = CERTIFICATE,
        propertyTarget: String = references.signature,
        signingTime: String = DEFAULT_TIME,
    ): XadesSignatureTree {
        var issuers = 0
        val properties =
            XadesCreationProperties(
                    references.copy(signature = propertyTarget),
                    profile,
                    ByteArray(DIGEST_BYTES),
                ) {
                    issuers++
                    XadesIssuerSerial(name = "CN=Example", number = "42")
                }
                .element(time = signingTime, mimeType = mime)
        check(issuers == if (profile == XadesCreationProfile.CLASSIC_BES) 1 else 0)
        val fields = if (hasLongDescription) withOversizedDescription(properties) else properties
        return XadesSignatureTree(
            references = expected,
            objectRoot = fields,
            certificateValue = certificate,
            method = SignatureMethod.RSA_SHA256,
        )
    }

    fun create(
        propertyTarget: String = references.signature,
        signingTime: String = DEFAULT_TIME,
    ): XmlXadesSignatureCreation.Created {
        val source = XmlSnapshot.prepare(SOURCE, idPolicy = policy, work = work)
        val result =
            XadesCreationPreparation(
                    tree = tree(propertyTarget = propertyTarget, signingTime = signingTime),
                    documents = documents,
                    limits = limits,
                    work = work,
                )
                .complete(
                    source = source,
                    publicKey = Unit,
                    signatureWidth = signature.size,
                    operations = this,
                ) { info ->
                    events.add("sign")
                    signed = info.copyOf()
                    signature.copyOf()
                }
        check(work.processedIdClaims == CLAIMS)
        check(
            events ==
                listOf(DIGEST_EVENT, DIGEST_EVENT, "sign", VERIFY_EVENT, MATCH_EVENT, MATCH_EVENT),
        )
        check(digested[0].decodeToString() == PAYLOAD)
        val properties = digested[1].decodeToString()
        check(">$signingTime<" in properties)
        check("""ObjectReference="#data"""" in properties)
        check("<kxsx:${profile.certificateProperty}>" in properties)
        val isClassic = profile == XadesCreationProfile.CLASSIC_BES
        check(("IssuerSerial" in properties) == isClassic)
        if (isClassic) check("CN=Example" in properties && ">42<" in properties)
        checkCopies(digested[0], result::payloadCanonicalBytes)
        checkCopies(digested[1], result::signedPropertiesCanonicalBytes)
        checkCopies(signed, result::signedInfoCanonicalBytes)
        return result
    }

    fun checkBindings(xml: String, signingTime: String = DEFAULT_TIME) {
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
                CreationDocumentSupport(
                    xmlLimits = limits.xml,
                    operationLimits = limits.signature,
                    idPolicy = policy,
                    work = replayWork,
                )
            val crypto = CreationCanonicalBudget(2 * (capacity / 3), this, replayWork.checkpoint)
            var visits = 0
            documents.verifyFinal(
                serialized = input,
                publicKey = Unit,
                crypto = crypto,
                expectedReferenceCount = 2,
            ) { snapshot, result ->
                visits++
                val readback = XadesCreationReadback(documents, limits, replayWork)
                if (rejection == null) {
                    val receipt =
                        readback.read(
                            serialized = input,
                            result = result,
                            snapshot = snapshot,
                            signatureTree = expected,
                            crypto = crypto,
                        )
                    check(receipt.xml == xml && crypto.remainingBytes == 0)
                    // Completion must issue exactly one more checkpoint after the verified read.
                    check(afterCompletion == sinceMatch + 1)
                    result.checkVerifiedProperties(
                        profile = XmlXadesProfile.valueOf(profile.name),
                        snapshot = snapshot,
                        work = replayWork,
                        oversizedMime = mime.length > MIME_LIMIT,
                        oversizedDescription = hasLongDescription,
                    )
                } else {
                    if (wrongTarget) {
                        checkWrongTarget(
                            profile = XmlXadesProfile.valueOf(profile.name),
                            snapshot = snapshot,
                            work = replayWork,
                            result = result,
                        )
                    }
                    expect(rejection) {
                        readback.read(
                            serialized = input,
                            result = result,
                            snapshot = snapshot,
                            signatureTree = expected,
                            crypto = crypto,
                        )
                    }
                }
            }
            check(visits == 1)
        }
        replay(tree(signingTime = signingTime), rejection = null)
        if (mime.length >= MIME_LIMIT) return
        replay(tree(certificate = "BQID"))
        replay(tree(certificate = "AQI"), rejection = SignatureRejection.VALUE_LIMIT)
        val nested =
            xml.replace(
                oldValue = ">AQID</kxsds:X509Certificate>",
                newValue = "><child/></kxsds:X509Certificate>",
            )
        check(nested != xml)
        replay(tree(), nested, SignatureRejection.STRUCTURE)
        val misdirected =
            xml.replace(oldValue = """Target="#sig"""", newValue = """Target="#bad"""")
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
    val measured = XadesProbe(profile, 16_384)
    val original = measured.create()
    val capacity = measured.capacity
    val exact = XadesProbe(profile, capacity)
    val created = exact.create()
    check(created.xml == original.xml)
    val beforeSign = listOf(DIGEST_EVENT, DIGEST_EVENT)
    for (ids in listOf(CLAIMS, CLAIMS - 1)) {
        val short = XadesProbe(profile = profile, maximum = capacity - 1, maxIds = ids)
        expect(SignatureRejection.CANONICAL_BYTES_LIMIT) { short.create() }
        check(short.events == beforeSign)
    }
    val short = XadesProbe(profile = profile, maximum = capacity, maxIds = CLAIMS - 1)
    try {
        short.create()
        error("ID preflight did not run")
    } catch (failure: XmlReferenceException) {
        check(failure.reason == XmlReferenceRejection.ID_LIMIT && short.events == beforeSign)
    }
    val badSignature = XadesProbe(profile, capacity)
    badSignature.isSignatureValid = false
    expect(bindingFailure) { badSignature.create() }
    check(badSignature.events == beforeSign + listOf("sign", VERIFY_EVENT))
    expect(bindingFailure) { XadesProbe(profile, capacity).create(propertyTarget = "bad") }
    val interrupted = XadesProbe(profile, capacity, stop = exact.checkpoints)
    try {
        interrupted.create()
        error("Receipt escaped cancellation")
    } catch (signal: CancellationException) {
        check(signal === interrupted.cancelled && interrupted.events == exact.events)
    }
    exact.checkBindings(created.xml)
    val impossible = "2100-02-29T12:00:00Z"
    val invalidCalendar = XadesProbe(profile, capacity)
    val invalidXml = invalidCalendar.create(signingTime = impossible).xml
    requireInvalidSigningTime {
        invalidCalendar.checkBindings(xml = invalidXml, signingTime = impossible)
    }
    for (length in MIME_LIMIT..(MIME_LIMIT + 1)) {
        val probe = XadesProbe(profile, 16_384, mime = "x/" + "a".repeat(length - 2))
        probe.checkBindings(probe.create().xml)
    }
    val combined =
        XadesProbe(
            profile = profile,
            maximum = 32_768,
            mime = "x".repeat(MIME_LIMIT + 1),
            hasLongDescription = true,
        )
    combined.checkBindings(combined.create().xml)
}

internal fun checkXadesPreparation() {
    for (profile in XadesCreationProfile.entries) checkProfile(profile)
}
