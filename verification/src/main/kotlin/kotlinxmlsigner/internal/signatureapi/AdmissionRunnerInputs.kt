package kotlinxmlsigner.internal.signatureapi

import java.io.File
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.c14n.CanonicalProjectionLimits
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureProjectionRequest
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureVerificationEngine
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val AD_SUPPLEMENT_TSV_FIELDS = 5
private const val AD_SUPPLEMENT_CASE_COUNT = 4
private const val AD_MAX_ASSET_BYTES = 8_388_608

internal data class AdSignedInput(
    val xml: String,
    val key: PublicKey,
    val signedInfo: ByteArray,
    val references: List<ByteArray>,
)

internal class AdInputs(private val existing: File, private val supplement: File) {
    init {
        val lines =
            read(File(supplement, "independent-serialized-checks.tsv"))
                .decodeToString()
                .lines()
                .filter { it.isNotEmpty() }
        check(
            lines.size == AD_SUPPLEMENT_CASE_COUNT + 1 &&
                lines.first() == "rsa-serialized-fixture-checks-v1",
        )
        val expected =
            listOf(
                "AD019_ELIGIBLE_NO_COMMENTS",
                "AD030_PREFIXLIST_UNUSED",
                "AD032_SOURCE_SHADOW",
                "AD033_SIGNEDINFO_ONLY",
            )
        val actual =
            lines.drop(1).map { line ->
                val fields = line.split('\t')
                check(
                    fields.size == AD_SUPPLEMENT_TSV_FIELDS &&
                        fields[1] == "SIGNATURE_VALUE_VALID" &&
                        fields[2] == "REFERENCES_VALID",
                )
                Base64.getDecoder().decode(fields[0]).decodeToString()
            }
        check(actual == expected) {
            "Supplement requires all four independently verified fixtures before execution."
        }
    }

    fun signed(name: String): AdSignedInput {
        require(name.matches(Regex("[A-Z0-9_]{1,80}")))
        val isSupplement = name.startsWith("AD0")
        val root = if (isSupplement) supplement else File(existing, "fixtures")
        val folder = File(root, name)
        val signedInfo = read(File(folder, "signedinfo.c14n"))
        val references = ArrayList<ByteArray>()
        var index = 0
        while (File(folder, "reference-$index.c14n").exists()) {
            references.add(read(File(folder, "reference-$index.c14n")))
            index++
        }
        check(references.isNotEmpty()) { "Fixture must have a real canonical Reference receipt." }
        return AdSignedInput(
            xml = read(File(folder, "source.xml")).decodeToString(throwOnInvalidSequence = true),
            key = key(root, "A2048"),
            signedInfo = signedInfo,
            references = references,
        )
    }

    fun wrongKey(): PublicKey = key(File(existing, "fixtures"), "B2048")

    private fun key(root: File, name: String): PublicKey =
        KeyFactory.getInstance("RSA")
            .generatePublic(X509EncodedKeySpec(read(File(root, "$name.public.x509"))))

    private fun read(file: File): ByteArray {
        require(file.isFile && file.length() <= AD_MAX_ASSET_BYTES.toLong()) {
            "Missing or excessive frozen fixture input."
        }
        return file.readBytes().also { check(it.size <= AD_MAX_ASSET_BYTES) }
    }
}

internal data class AdEngineOptions(
    val targetId: String = "p1",
    val referenceIndex: Int = 0,
    val isCapturing: Boolean = true,
    val isIdRegistered: Boolean = true,
)

internal data class AdEngineRun(
    val snapshot: XmlSnapshot,
    val work: XmlSelectionWork,
    val result: SignatureEngineResult,
    val target: XmlNodeKey?,
)

/** Every returned Boolean and digest comes from the real production JCA adapter. */
internal class AdReceiptCrypto(
    private val delegate: SignatureCrypto,
    private val input: AdSignedInput,
    private val evidence: AdEvidence,
) : SignatureCrypto {
    private var referenceIndex: Int = 0

    override fun verify(
        key: PublicKey,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean {
        check(method == SignatureMethod.RSA_SHA256)
        check(signedInfo.contentEquals(input.signedInfo)) {
            "Actual SignedInfo differs from independent fixture receipt."
        }
        evidence.realVerifyCalls++
        return delegate.verify(
            key = key,
            signedInfo = signedInfo,
            signatureValue = signatureValue,
            method = method,
        )
    }

    override fun digest(canonicalBytes: ByteArray): ByteArray {
        check(referenceIndex < input.references.size)
        check(canonicalBytes.contentEquals(input.references[referenceIndex])) {
            "Actual Reference differs from independent fixture receipt."
        }
        referenceIndex++
        evidence.realDigestCalls++
        return delegate.digest(canonicalBytes)
    }
}

internal suspend fun adEngine(
    input: AdSignedInput,
    evidence: AdEvidence,
    options: AdEngineOptions = AdEngineOptions(),
): AdEngineRun {
    val context = currentCoroutineContext()
    val work = XmlSelectionWork(XmlReferenceLimits()) { context.ensureActive() }
    val policy =
        if (options.isIdRegistered) {
            XmlIdPolicy(listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")))
        } else {
            XmlIdPolicy()
        }
    val snapshot =
        XmlSnapshot.prepare(xml = input.xml, idPolicy = policy, limits = XmlLimits(), work = work)
    val target = adFixtureElement(snapshot, options.targetId, work)
    val projection =
        if (options.isCapturing) {
            SignatureProjectionRequest(
                target = target,
                referenceIndex = options.referenceIndex,
                budget = CanonicalProjectionBudget(CanonicalProjectionLimits(), work.checkpoint),
            )
        } else {
            null
        }
    val crypto =
        AdReceiptCrypto(
            delegate = JcaSignatureCrypto(SignatureRsaPolicy(), work.checkpoint),
            input = input,
            evidence = evidence,
        )
    val result =
        SignatureVerificationEngine(
                tree = SignatureTree(snapshot, work),
                limits = SignatureOperationLimits(),
                xmlOutputLimit = XmlLimits().maxOutputBytes,
                crypto = crypto,
                projection = projection,
            )
            .verify(signature = adFixtureElement(snapshot, "sig1", work), key = input.key)
    return AdEngineRun(snapshot = snapshot, work = work, result = result, target = target)
}

internal fun adMutatedSecond(input: AdSignedInput): AdSignedInput {
    check(input.references.size == 2)
    check(
        input.xml.indexOf(AD_SECOND_TEXT_ANCHOR) >= 0 &&
            input.xml.indexOf(AD_SECOND_TEXT_ANCHOR) ==
                input.xml.lastIndexOf(AD_SECOND_TEXT_ANCHOR),
    )
    val changed =
        input.references[1]
            .decodeToString()
            .replace(oldValue = AD_SECOND_TEXT_ANCHOR, newValue = ">changed<")
            .encodeToByteArray()
    check(!MessageDigest.isEqual(changed, input.references[1]))
    return input.copy(
        xml = input.xml.replace(oldValue = AD_SECOND_TEXT_ANCHOR, newValue = ">changed<"),
        references = listOf(input.references[0], changed),
    )
}

private fun adFixtureElement(
    snapshot: XmlSnapshot,
    identifier: String,
    work: XmlSelectionWork,
): XmlNodeKey {
    var result: XmlNodeKey? = null
    for (ordinal in 1 until snapshot.nodeCount) {
        work.selectionVisit()
        val record = snapshot.recordAtOrdinal(ordinal)
        val node = record.node
        if (node is XmlElement && adHasIdentifier(node = node, identifier = identifier)) {
            check(result == null) { "Fixture location must be unique independently of ID policy." }
            result = record.key
        }
    }
    return checkNotNull(result) { "Required fixture location is absent." }
}

private fun adHasIdentifier(node: XmlElement, identifier: String): Boolean =
    node.attributes.any { attribute ->
        attribute.name.namespaceUri.isEmpty() &&
            attribute.name.localName == "Id" &&
            attribute.value == identifier
    }
