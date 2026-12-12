package kotlinxmlsigner.internal.soap

import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.c14n.CanonicalProjectionLimits
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureVerificationEngine
import kotlinxmlsigner.internal.signature.VerificationOperations
import kotlinxmlsigner.internal.xml.XmlIdRegistration

private const val ROUTE_ID = "route"
private const val VERIFY_CALL = "verify"
private const val HASH = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
private const val DS = "http://www.w3.org/2000/09/xmldsig#"
private const val PROFILE =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3"
private const val SIGNED_TOKEN =
    """<w:BinarySecurityToken u:Id="cert" ValueType="$PROFILE">AQI=</w:BinarySecurityToken>"""
private const val INFO =
    """<KeyInfo><w:SecurityTokenReference><w:Reference URI="#cert"/></w:SecurityTokenReference></KeyInfo>"""
private const val SHA256_BYTES = 32
internal val routingHeader = XmlExpandedName(namespaceUri = "urn:example", localName = "Route")

/** Synthetic shape controls use explicit key and digest outcomes. */
internal fun soapEnvelope(namespace: String, pinned: Boolean): String {
    val token = if (pinned) SIGNED_TOKEN else ""
    val info = if (pinned) INFO else ""
    val ids = listOfNotNull(ROUTE_ID, "data", "time", "cert".takeIf { pinned })
    val refs =
        ids.joinToString("") { id ->
            """<Reference URI="#$id"><Transforms><Transform Algorithm="${SignatureAlgorithms.EXCLUSIVE}"/></Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>$HASH</DigestValue></Reference>"""
        }
    return """<s:Envelope xmlns:s="$namespace" xmlns:w="$WSSE" xmlns:u="$WSU">
        <s:Header>
            <r:Route xmlns:r="urn:example" u:Id="route">north</r:Route>
            <w:Security><u:Timestamp u:Id="time"/>$token<Signature xmlns="$DS"><SignedInfo><CanonicalizationMethod Algorithm="${SignatureAlgorithms.EXCLUSIVE}"/><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>$refs</SignedInfo><SignatureValue>AQ==</SignatureValue>$info</Signature></w:Security>
        </s:Header>
        <s:Body u:Id="data">item</s:Body>
    </s:Envelope>"""
        .trimIndent()
}

internal class SoapHandle

internal class SoapProbe(
    private val expectedKey: SoapHandle,
    private val failedId: String? = null,
) : VerificationOperations<SoapHandle> {
    val observed = mutableListOf<String>()

    override fun verify(
        key: SoapHandle,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean {
        check(method == SignatureMethod.RSA_SHA256 && signedInfo.isNotEmpty())
        check(signatureValue.contentEquals(byteArrayOf(1)))
        observed.add(VERIFY_CALL)
        return key === expectedKey
    }

    override fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean {
        val id = canonicalBytes.decodeToString().substringAfter("u:Id=\"").substringBefore('"')
        check(expected.contentEquals(ByteArray(SHA256_BYTES) { it.toByte() }))
        observed.add(id)
        return id != failedId
    }
}

private fun SoapProbe.checkMessage(
    xml: String,
    credential: SoapVerificationCredential<SoapHandle>,
): SoapSignatureCheck {
    val work = XmlSelectionWork(XmlReferenceLimits()) {}
    val ids = XmlIdPolicy(listOf(XmlIdRegistration(namespaceUri = WSU, localName = "Id")))
    val snapshot = XmlSnapshot.prepare(xml, idPolicy = ids, work = work)
    val tree = SignatureTree(snapshot, work)
    val engine =
        SignatureVerificationEngine(
            tree = tree,
            limits = SignatureOperationLimits(),
            xmlOutputLimit = Int.MAX_VALUE,
            crypto = this,
        )
    return SoapProfileSignature(tree, engine)
        .verify(
            expectedTarget = null,
            requiresTimestamp = true,
            requiredHeaders = listOf(routingHeader),
            credential = credential,
            budget = CanonicalProjectionBudget(CanonicalProjectionLimits()) {},
        )
}

internal fun checkSoapVerification() {
    val key = SoapHandle()
    val direct = SoapVerificationCredential.Key(key)
    val pinned =
        SoapVerificationCredential.Pinned(
            SoapCertificatePin { read ->
                check(read(2).contentEquals(byteArrayOf(1, 2)))
                key
            },
        )
    for (namespace in listOf(SOAP_11, SOAP_12)) {
        val probe = SoapProbe(key)
        val unpinned = probe.checkMessage(soapEnvelope(namespace, pinned = false), direct)
        check(unpinned.authenticated != null && unpinned.authenticatedToken == null)
        check(probe.observed == listOf(VERIFY_CALL, ROUTE_ID, "data", "time"))
        val xml = soapEnvelope(namespace, pinned = true)
        val match = SoapProbe(key)
        val verified = match.checkMessage(xml, pinned)
        check(
            verified.authenticated?.run { body.id } == "data" &&
                verified.authenticatedToken?.id == "cert",
        )
        check(match.observed == listOf(VERIFY_CALL, ROUTE_ID, "data", "time", "cert"))
        for (id in listOf("data", ROUTE_ID, "time", "cert")) {
            val invalid = SoapProbe(key, id).checkMessage(xml, pinned)
            check(invalid.authenticated == null && invalid.authenticatedToken == null)
        }
        val missing = SoapProbe(key)
        try {
            missing.checkMessage(
                xml.replace(
                    oldValue = "<Reference URI=\"#cert\"",
                    newValue = "<Reference URI=\"#lost\"",
                ),
                pinned,
            )
            error("Unexpected token selection")
        } catch (failure: SignatureOperationException) {
            check(failure.reason == SignatureRejection.SIGNING_CERTIFICATE_MISMATCH)
        }
        check(missing.observed.isEmpty())
    }
}
