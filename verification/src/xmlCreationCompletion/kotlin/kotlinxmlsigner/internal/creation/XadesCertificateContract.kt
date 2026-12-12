package kotlinxmlsigner.internal.creation

import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.encoding.Base64
import kotlinxmlsigner.XmlClassicEpesPolicyStatus
import kotlinxmlsigner.XmlXadesCertificateBinding
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xades.ClassicEpesPolicyRequirement
import kotlinxmlsigner.internal.xades.PROFILE_NS
import kotlinxmlsigner.internal.xades.ProfileCertificateIdentity
import kotlinxmlsigner.internal.xades.ProfileSemanticCertificate
import kotlinxmlsigner.internal.xades.ProfileSemanticFailure
import kotlinxmlsigner.internal.xades.ProfileSemanticTree
import kotlinxmlsigner.internal.xades.XadesProfileInspection
import kotlinxmlsigner.internal.xades.XadesUnsignedScope
import kotlinxmlsigner.internal.xades.policy.PolicyUriParser
import kotlinxmlsigner.internal.xades.semanticReject
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val DIGEST_BYTES = 32
private const val NAME_LIMIT = 1024
private const val SERIAL_LIMIT = 128
private const val HINT_LIMIT = 4096
private const val CERTIFICATE_LIMIT = 16_384
private const val TEXT_FACTOR = 8
private const val DIGEST_EVENT = "DIGEST"
private const val INVALID_FIELD = "invalid"
private const val EMBEDDED_ORDER = "DIGEST EMBEDDED"

private val classic = XmlXadesProfile.CLASSIC_BES
private val baseline = XmlXadesProfile.BASELINE_B_B
private val expectedCertificate = byteArrayOf(1, 2, 3)
private val zeroDigest = Base64.encode(ByteArray(DIGEST_BYTES))
private const val ORDER = "DIGEST NAME SERIAL EMBEDDED"
private const val GRAMMAR_FAILURE = "PROPERTY_GRAMMAR"
private const val SIZE_FAILURE = "INVALID_BASE64_OR_BOUND"

/** Records the exact arguments delivered to the identity boundary. No cryptography. */
private class CertificateProbe : ProfileCertificateIdentity {
    override val maximumCertificateBytes = CERTIFICATE_LIMIT
    val events = mutableListOf<String>()
    var stop: CancellationException? = null

    override fun matchesDigest(digest: ByteArray): Boolean {
        events.add(DIGEST_EVENT)
        stop?.let { throw it }
        return digest.contentEquals(ByteArray(DIGEST_BYTES))
    }

    override fun matchesEmbedded(encoded: ByteArray): Boolean {
        events.add("EMBEDDED")
        return encoded.contentEquals(expectedCertificate)
    }

    override fun matchesIssuer(name: String, readSerial: () -> String): Boolean {
        events.add("NAME")
        if (name == INVALID_FIELD) semanticReject("ISSUER_NAME_INVALID")
        val serial = readSerial()
        events.add("SERIAL")
        if (serial == INVALID_FIELD) semanticReject("ISSUER_SERIAL_INVALID")
        return name == "CN=Example" && serial == "42"
    }

    override fun checkIssuerSerialV2(encoded: ByteArray) {
        events.add("HINT")
        check(encoded.contentEquals(ByteArray(HINT_LIMIT)))
    }
}

internal fun checkVerifiedCertificate(
    tree: ProfileSemanticTree,
    profile: XmlXadesProfile,
    signed: XmlNodeKey,
    signature: XmlNodeKey,
) {
    val probe = CertificateProbe()
    val reader = ProfileSemanticCertificate(tree, probe)
    val cert = reader.check(signed, profile)
    reader.checkKeyInfo(signature, profile)
    check((cert != null) == (profile == baseline))
    cert?.let(reader::checkBaselineHint)
    check(probe.events.joinToString(" ") == if (profile == classic) ORDER else EMBEDDED_ORDER)
}

private fun digest(value: String = zeroDigest) =
    """<CertDigest><ds:DigestMethod Algorithm="${SignatureAlgorithms.SHA256}"/><ds:DigestValue>$value</ds:DigestValue></CertDigest>"""

private fun issuer(name: String = "CN=Example", serial: String = "42") =
    "<IssuerSerial><ds:X509IssuerName>$name</ds:X509IssuerName>" +
        "<ds:X509SerialNumber>$serial</ds:X509SerialNumber></IssuerSerial>"

private fun keyInfo(encoded: String = "AQID") =
    "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>$encoded</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"

private fun inspect(
    profile: XmlXadesProfile,
    fields: String,
    probe: CertificateProbe,
    info: String = keyInfo(),
) {
    val label = if (profile == classic) "SigningCertificate" else "SigningCertificateV2"
    val work = XmlSelectionWork(XmlReferenceLimits()) {}
    val xml =
        """<root xmlns="$PROFILE_NS" xmlns:ds="${SignatureAlgorithms.NAMESPACE}"><$label><Cert>$fields</Cert></$label>$info</root>"""
    val snapshot = XmlSnapshot.prepare(xml = xml, work = work)
    val reader =
        ProfileSemanticCertificate(ProfileSemanticTree(SignatureTree(snapshot, work)), probe)
    val cert = reader.check(snapshot.rootKey, profile)
    reader.checkKeyInfo(snapshot.rootKey, profile)
    cert?.let(reader::checkBaselineHint)
}

private fun XmlXadesProfile.expectRejection(
    fields: String,
    code: String,
    order: String,
    mismatch: Boolean = false,
    info: String = keyInfo(),
) {
    val probe = CertificateProbe()
    try {
        inspect(profile = this, fields = fields, probe = probe, info = info)
        error("Accepted $code")
    } catch (failure: ProfileSemanticFailure) {
        check(failure.status == XmlXadesProfileStatus.REJECTED && failure.code == code) {
            "Expected $code, received ${failure.status}/${failure.code}"
        }
        check(failure.isCertificateMismatch == mismatch)
        check(probe.events.joinToString(" ") == order)
    }
}

private fun checkClassicOrder() {
    val noKey = CertificateProbe()
    inspect(profile = classic, fields = digest() + issuer(), probe = noKey, info = "")
    check(noKey.events == listOf(DIGEST_EVENT, "NAME", "SERIAL"))
    classic.expectRejection(
        fields = digest() + issuer(name = INVALID_FIELD, serial = "9".repeat(SERIAL_LIMIT + 1)),
        code = "ISSUER_NAME_INVALID",
        order = "DIGEST NAME",
    )
    classic.expectRejection(
        fields = digest() + issuer(name = "CN=Other", serial = INVALID_FIELD),
        code = "ISSUER_SERIAL_INVALID",
        order = "DIGEST NAME SERIAL",
    )
    classic.expectRejection(
        fields = digest() + issuer("CN=Other"),
        code = "ISSUER_SERIAL_IDENTITY_MISMATCH",
        order = "DIGEST NAME SERIAL",
        mismatch = true,
    )
    classic.expectRejection(
        fields = digest() + issuer(serial = "9".repeat(SERIAL_LIMIT + 1)),
        code = GRAMMAR_FAILURE,
        order = "DIGEST NAME",
    )
    classic.expectRejection(
        fields = digest() + issuer("x".repeat(NAME_LIMIT + 1)),
        code = GRAMMAR_FAILURE,
        order = DIGEST_EVENT,
    )
    classic.expectRejection(
        fields = digest("AA==") + digest(),
        code = "PROPERTY_CARDINALITY_OR_ORDER",
        order = "",
    )
}

private fun checkBaselineOrder() {
    val invalidHint = digest() + "<IssuerSerialV2>!</IssuerSerialV2>"
    baseline.expectRejection(
        fields = invalidHint,
        code = "KEY_INFO_CARDINALITY",
        order = DIGEST_EVENT,
        info = "",
    )
    baseline.expectRejection(
        fields = invalidHint,
        code = "EMBEDDED_CERTIFICATE_IDENTITY_MISMATCH",
        order = EMBEDDED_ORDER,
        mismatch = true,
        info = keyInfo("BAUG"),
    )
    baseline.expectRejection(fields = invalidHint, code = "INVALID_BASE64", order = EMBEDDED_ORDER)
    baseline.expectRejection(
        fields = digest() + issuer(),
        code = "BASELINE_CERTIFICATE_FIELDS",
        order = EMBEDDED_ORDER,
    )
    baseline.expectRejection(
        fields = digest("AA==") + digest(),
        code = "MISSING_OR_DUPLICATE_CERTDIGEST",
        order = "",
    )
    val exact = CertificateProbe()
    val hint = Base64.encode(ByteArray(HINT_LIMIT))
    inspect(baseline, digest() + "<IssuerSerialV2>$hint</IssuerSerialV2>", exact)
    check(exact.events == listOf(DIGEST_EVENT, "EMBEDDED", "HINT"))
    for ((value, reason) in
        listOf(
            Base64.encode(ByteArray(HINT_LIMIT + 1)) to SIZE_FAILURE,
            " ".repeat(HINT_LIMIT * TEXT_FACTOR + 1) to GRAMMAR_FAILURE,
        )) {
        baseline.expectRejection(
            fields = digest() + "<IssuerSerialV2>$value</IssuerSerialV2>",
            code = reason,
            order = EMBEDDED_ORDER,
        )
    }
    for ((value, reason) in
        listOf(
            Base64.encode(ByteArray(CERTIFICATE_LIMIT + 1)) to SIZE_FAILURE,
            " ".repeat(CERTIFICATE_LIMIT * TEXT_FACTOR + 1) to GRAMMAR_FAILURE,
        )) {
        baseline.expectRejection(
            fields = digest(),
            code = reason,
            order = DIGEST_EVENT,
            info = keyInfo(value),
        )
    }
}

internal fun checkCertificateFields() {
    checkClassicOrder()
    checkBaselineOrder()
    for (profile in listOf(classic, baseline)) {
        profile.expectRejection(
            fields = digest("AA=="),
            code = "SIGNED_CERTIFICATE_DIGEST_MISMATCH",
            order = DIGEST_EVENT,
            mismatch = true,
        )
        profile.expectRejection(
            fields = digest(Base64.encode(ByteArray(DIGEST_BYTES + 1))),
            code = SIZE_FAILURE,
            order = "",
        )
        profile.expectRejection(
            fields = digest(" ".repeat(DIGEST_BYTES * TEXT_FACTOR + 1)),
            code = GRAMMAR_FAILURE,
            order = "",
        )
        val probe = CertificateProbe()
        val stop = CancellationException("Stop during certificate comparison")
        probe.stop = stop
        try {
            inspect(profile, digest(), probe)
            error("Certificate cancellation ignored")
        } catch (failure: CancellationException) {
            check(failure === stop && probe.events == listOf(DIGEST_EVENT))
        }
    }
}

/** Run the complete semantic reader without a worker, a platform parser or JCA. */
internal fun checkProfileInspection(
    tree: ProfileSemanticTree,
    profile: XmlXadesProfile,
    verified: SignatureEngineResult,
) {
    val reader = XadesProfileInspection(tree, XadesUnsignedScope.BASE_ONLY)
    val identity = CertificateProbe()
    fun inspect(input: SignatureEngineResult, policy: ClassicEpesPolicyRequirement? = null) =
        reader.inspect(
            verified = input,
            profile = profile,
            expectedPolicy = policy,
            certificate = identity,
        )
    val invalid = inspect(verified.copy(signatureState = SignatureCheckState.INVALID))
    check(invalid.assessment.status == XmlXadesProfileStatus.NOT_ASSESSED)
    check(invalid.certificateBinding == XmlXadesCertificateBinding.NOT_ASSESSED)
    check(invalid.dataReference == null && invalid.claimedSigningTime == null)
    check(identity.events.isEmpty())

    val accepted = inspect(verified)
    check(accepted.assessment.selected == profile)
    check(accepted.assessment.status == XmlXadesProfileStatus.CONFORMS)
    check(accepted.assessment.signedPropertiesReferenceIndex == 1)
    check(accepted.certificateBinding == XmlXadesCertificateBinding.MATCH)
    check(accepted.policy.status == XmlClassicEpesPolicyStatus.NOT_ASSESSED)
    check(accepted.dataReference?.index == 0)
    check(accepted.claimedSigningTime == "2026-12-01T12:00:00Z")
    if (profile == classic) {
        val required =
            ClassicEpesPolicyRequirement(
                identifier = "urn:policy:example",
                permittedSpuri = "https://example.org/policy",
                uriParser = PolicyUriParser { error("Missing policy has no URI") },
                matchesDigest = { error("Missing policy has no digest") },
            )
        val absent = inspect(verified, required)
        check(absent.assessment.status == XmlXadesProfileStatus.CONFORMS)
        check(absent.policy.status == XmlClassicEpesPolicyStatus.REJECTED)
        check(absent.policy.reason == "POLICY_PROPERTY_MISSING")
    }
}
