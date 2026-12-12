package kotlinxmlsigner.internal.creation

import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.encoding.Base64
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xades.PROFILE_NS
import kotlinxmlsigner.internal.xades.ProfileCertificateIdentity
import kotlinxmlsigner.internal.xades.ProfileSemanticCertificate
import kotlinxmlsigner.internal.xades.ProfileSemanticFailure
import kotlinxmlsigner.internal.xades.ProfileSemanticTree
import kotlinxmlsigner.internal.xades.semanticReject
import kotlinxmlsigner.internal.xml.XmlNodeKey

private val classic = XmlXadesProfile.CLASSIC_BES
private val baseline = XmlXadesProfile.BASELINE_B_B
private val zeroDigest = Base64.encode(ByteArray(32))
private const val ORDER = "DIGEST NAME SERIAL EMBEDDED"
private const val GRAMMAR_FAILURE = "PROPERTY_GRAMMAR"
private const val SIZE_FAILURE = "INVALID_BASE64_OR_BOUND"

/** Records the exact arguments delivered to the identity boundary. No cryptography. */
private class CertificateProbe : ProfileCertificateIdentity {
    override val maximumCertificateBytes = 16_384
    val events = mutableListOf<String>()
    var stop: CancellationException? = null

    override fun matchesDigest(digest: ByteArray): Boolean {
        events.add("DIGEST")
        stop?.let { throw it }
        return digest.contentEquals(ByteArray(32))
    }

    override fun matchesEmbedded(encoded: ByteArray): Boolean {
        events.add("EMBEDDED")
        return encoded.contentEquals(byteArrayOf(1, 2, 3))
    }

    override fun matchesIssuer(name: String, readSerial: () -> String): Boolean {
        events.add("NAME")
        if (name == "invalid") semanticReject("ISSUER_NAME_INVALID")
        val serial = readSerial()
        events.add("SERIAL")
        if (serial == "invalid") semanticReject("ISSUER_SERIAL_INVALID")
        return name == "CN=Example" && serial == "42"
    }

    override fun checkIssuerSerialV2(encoded: ByteArray) {
        events.add("HINT")
        check(encoded.contentEquals(ByteArray(4096)))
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
    check(probe.events.joinToString(" ") == if (profile == classic) ORDER else "DIGEST EMBEDDED")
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

private fun expectRejection(
    profile: XmlXadesProfile,
    fields: String,
    code: String,
    order: String,
    mismatch: Boolean = false,
    info: String = keyInfo(),
) {
    val probe = CertificateProbe()
    try {
        inspect(profile, fields, probe, info)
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
    inspect(classic, digest() + issuer(), noKey, info = "")
    check(noKey.events == listOf("DIGEST", "NAME", "SERIAL"))
    expectRejection(
        classic,
        digest() + issuer("invalid", "9".repeat(129)),
        "ISSUER_NAME_INVALID",
        "DIGEST NAME",
    )
    expectRejection(
        classic,
        digest() + issuer("CN=Other", "invalid"),
        "ISSUER_SERIAL_INVALID",
        "DIGEST NAME SERIAL",
    )
    expectRejection(
        classic,
        digest() + issuer("CN=Other"),
        "ISSUER_SERIAL_IDENTITY_MISMATCH",
        "DIGEST NAME SERIAL",
        mismatch = true,
    )
    expectRejection(
        classic,
        digest() + issuer(serial = "9".repeat(129)),
        GRAMMAR_FAILURE,
        "DIGEST NAME",
    )
    expectRejection(classic, digest() + issuer("x".repeat(1025)), GRAMMAR_FAILURE, "DIGEST")
    expectRejection(classic, digest("AA==") + digest(), "PROPERTY_CARDINALITY_OR_ORDER", "")
}

private fun checkBaselineOrder() {
    val invalidHint = digest() + "<IssuerSerialV2>!</IssuerSerialV2>"
    expectRejection(baseline, invalidHint, "KEY_INFO_CARDINALITY", "DIGEST", info = "")
    expectRejection(
        baseline,
        invalidHint,
        "EMBEDDED_CERTIFICATE_IDENTITY_MISMATCH",
        "DIGEST EMBEDDED",
        mismatch = true,
        info = keyInfo("BAUG"),
    )
    expectRejection(baseline, invalidHint, "INVALID_BASE64", "DIGEST EMBEDDED")
    expectRejection(baseline, digest() + issuer(), "BASELINE_CERTIFICATE_FIELDS", "DIGEST EMBEDDED")
    expectRejection(baseline, digest("AA==") + digest(), "MISSING_OR_DUPLICATE_CERTDIGEST", "")
    val exact = CertificateProbe()
    val hint = Base64.encode(ByteArray(4096))
    inspect(baseline, digest() + "<IssuerSerialV2>$hint</IssuerSerialV2>", exact)
    check(exact.events == listOf("DIGEST", "EMBEDDED", "HINT"))
    for ((value, reason) in
        listOf(
            Base64.encode(ByteArray(4097)) to SIZE_FAILURE,
            " ".repeat(32769) to GRAMMAR_FAILURE,
        )) {
        expectRejection(
            baseline,
            digest() + "<IssuerSerialV2>$value</IssuerSerialV2>",
            reason,
            "DIGEST EMBEDDED",
        )
    }
    for ((value, reason) in
        listOf(
            Base64.encode(ByteArray(16385)) to SIZE_FAILURE,
            " ".repeat(131073) to GRAMMAR_FAILURE,
        )) {
        expectRejection(baseline, digest(), reason, "DIGEST", info = keyInfo(value))
    }
}

internal fun checkCertificateFields() {
    checkClassicOrder()
    checkBaselineOrder()
    for (profile in listOf(classic, baseline)) {
        expectRejection(
            profile,
            digest("AA=="),
            "SIGNED_CERTIFICATE_DIGEST_MISMATCH",
            "DIGEST",
            mismatch = true,
        )
        expectRejection(profile, digest(Base64.encode(ByteArray(33))), SIZE_FAILURE, "")
        expectRejection(profile, digest(" ".repeat(257)), GRAMMAR_FAILURE, "")
        val probe = CertificateProbe()
        val stop = CancellationException("Stop during certificate comparison")
        probe.stop = stop
        try {
            inspect(profile, digest(), probe)
            error("Certificate cancellation ignored")
        } catch (failure: CancellationException) {
            check(failure === stop && probe.events == listOf("DIGEST"))
        }
    }
    println("Checked certificate field order, identity and bounds.")
}
