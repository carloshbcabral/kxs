package kotlinxmlsigner.internal.signature

import java.security.MessageDigest
import java.security.PublicKey
import java.util.Base64
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.elementAtPath

private const val PAYLOAD: String = """<p Id="p">value</p>"""
internal const val MODULUS_BYTES: Int = 256
private const val REVIEW_ID_WIDTH: Int = 3
private const val OUTPUT_LIMIT: Int = 1_048_576
private const val CONTROL_COUNT: Int = 17

private class ReviewCrypto(
    private val work: XmlSelectionWork,
    private val expectedTriplets: Int,
    private val isSignatureValid: Boolean = true,
) : SignatureCrypto {
    var verifyCalls: Int = 0
        private set

    override fun verify(
        key: PublicKey,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean {
        check(method == SignatureMethod.RSA_SHA256)
        check(work.decodedPercentTriplets == expectedTriplets)
        verifyCalls++
        return isSignatureValid
    }

    override fun digest(canonicalBytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(canonicalBytes)
}

private fun tree(uri: String, references: Int = 1): SignatureTree {
    val digest =
        Base64.getEncoder()
            .encodeToString(
                MessageDigest.getInstance("SHA-256").digest(PAYLOAD.encodeToByteArray()),
            )
    val signatureValue = Base64.getEncoder().encodeToString(ByteArray(MODULUS_BYTES))
    val reference =
        """<ds:Reference URI="$uri"><ds:DigestMethod Algorithm="${SignatureAlgorithms.SHA256}"/><ds:DigestValue>$digest</ds:DigestValue></ds:Reference>"""
    val xml =
        """<r>$PAYLOAD<ds:Signature xmlns:ds="${SignatureAlgorithms.NAMESPACE}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="${SignatureAlgorithms.C14N10}"/><ds:SignatureMethod Algorithm="${SignatureAlgorithms.RSA_SHA256}"/>${reference.repeat(references)}</ds:SignedInfo><ds:SignatureValue>$signatureValue</ds:SignatureValue></ds:Signature></r>"""
    val work = XmlSelectionWork(limits = XmlReferenceLimits(), checkpoint = {})
    val policy =
        XmlIdPolicy(
            registrations = listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")),
            limits = work.limits,
            checkpoint = work.checkpoint,
        )
    return SignatureTree(
        snapshot = XmlSnapshot.prepare(xml = xml, idPolicy = policy, work = work),
        work = work,
    )
}

private fun aggregate(
    signature: SignatureCheckState,
    first: SignatureCheckState,
    second: SignatureCheckState,
    expected: SignatureCheckState,
) {
    val source = tree(uri = "#p", references = 2)
    val key = source.snapshot.elementAtPath(listOf(1), source.work.checkpoint)
    val shape = SignatureShapeParser(tree = source, limits = SignatureOperationLimits()).parse(key)
    val result =
        SignatureEngineResult(
            shape = shape,
            signatureState = signature,
            references =
                listOf(
                    SignatureReferenceCheck(reference = shape.references[0], state = first),
                    SignatureReferenceCheck(reference = shape.references[1], state = second),
                ),
        )
    check(result.integrityState == expected)
}

private fun uriPreflight(uri: String) {
    val source = tree(uri = uri)
    val crypto = ReviewCrypto(source.work, expectedTriplets = 0, isSignatureValid = false)
    val engine =
        SignatureVerificationEngine(
            tree = source,
            limits = SignatureOperationLimits(),
            xmlOutputLimit = OUTPUT_LIMIT,
            crypto = crypto,
        )
    try {
        engine.verify(
            source.snapshot.elementAtPath(listOf(1), source.work.checkpoint),
            FailingRsaKey(AssertionError("Key must not be read.")),
        )
    } catch (failure: XmlReferenceException) {
        check(failure.reason == XmlReferenceRejection.UNSUPPORTED_REFERENCE)
        check(crypto.verifyCalls == 0)
        return
    }
    error("External URI preflight did not reject before crypto.")
}

private fun singleDecode() {
    val source = tree("#%70")
    val crypto = ReviewCrypto(source.work, expectedTriplets = 1)
    val engine =
        SignatureVerificationEngine(
            tree = source,
            limits = SignatureOperationLimits(),
            xmlOutputLimit = OUTPUT_LIMIT,
            crypto = crypto,
        )
    val result =
        engine.verify(
            source.snapshot.elementAtPath(listOf(1), source.work.checkpoint),
            FailingRsaKey(AssertionError("Controlled crypto does not inspect keys.")),
        )
    check(crypto.verifyCalls == 1 && source.work.decodedPercentTriplets == 1)
    check(result.integrityState == SignatureCheckState.VALID)
}

private fun aggregationCases(): List<Pair<String, () -> Unit>> =
    listOf(
        "SR001" to
            {
                aggregate(
                    signature = SignatureCheckState.VALID,
                    first = SignatureCheckState.VALID,
                    second = SignatureCheckState.VALID,
                    expected = SignatureCheckState.VALID,
                )
            },
        "SR002" to
            {
                aggregate(
                    signature = SignatureCheckState.VALID,
                    first = SignatureCheckState.VALID,
                    second = SignatureCheckState.NOT_EVALUATED,
                    expected = SignatureCheckState.NOT_EVALUATED,
                )
            },
        "SR003" to
            {
                aggregate(
                    signature = SignatureCheckState.VALID,
                    first = SignatureCheckState.INVALID,
                    second = SignatureCheckState.NOT_EVALUATED,
                    expected = SignatureCheckState.INVALID,
                )
            },
        "SR004" to
            {
                aggregate(
                    signature = SignatureCheckState.INVALID,
                    first = SignatureCheckState.NOT_EVALUATED,
                    second = SignatureCheckState.NOT_EVALUATED,
                    expected = SignatureCheckState.INVALID,
                )
            },
    )

private fun referenceCases(): List<Pair<String, () -> Unit>> =
    listOf(
        "SR013" to { uriPreflight("file:///unused") },
        "SR014" to { uriPreflight("other.xml#p1") },
        "SR015" to ::singleDecode,
    )

/** Private controls only; controlled crypto never represents a mathematically valid RSA proof. */
internal object SignatureReviewControls {
    @JvmStatic
    fun main(arguments: Array<String>) {
        require(arguments.isEmpty())
        val tests = (aggregationCases() + providerCases() + referenceCases()).sortedBy { it.first }
        val expectedIds =
            (1..CONTROL_COUNT).map {
                "SR" + it.toString().padStart(length = REVIEW_ID_WIDTH, padChar = '0')
            }
        check(tests.map { it.first } == expectedIds)
        val rows = tests.map { (id, action) ->
            action()
            """{"id":"$id","status":"PASS"}"""
        }
        System.out.println(
            """{"completed":true,"allPassed":true,"matrix":"signature-static-review-controls-v4","count":${rows.size},"cases":[${rows.joinToString(",")}]}""",
        )
    }
}
