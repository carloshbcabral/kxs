package kotlinxmlsigner.internal.xades

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlin.io.encoding.Base64
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.internal.certificate.PathFixture
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.EcdsaSignatureCurve
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureEcdsaFormat
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val DS = SignatureAlgorithms.NAMESPACE
private const val DATA = """<Payload Id="p">value</Payload>"""
internal const val FIXTURE_SIGNING_TIME = "2026-12-01T00:00:00Z"
private const val ISSUER = "Issuer"

internal data class ProfileClaims(
    val signingTimes: List<String> = listOf(FIXTURE_SIGNING_TIME),
    val mimeType: String? = "text/xml",
)

internal class SignedProfileFixture {
    val signer = PathFixture(ISSUER)
    val der = signer.issue(signer)

    fun prepare(
        xml: String,
        rsaPolicy: XmlSignatureRsaPolicy = XmlSignatureRsaPolicy(),
        limits: XmlReferenceLimits = XmlReferenceLimits(),
        checkpoint: () -> Unit = {},
    ): PreparedProfile {
        var isReady = false
        val work = XmlSelectionWork(limits) { if (isReady) checkpoint() }
        val ids = XmlIdPolicy(listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")))
        val snapshot = XmlSnapshot.prepare(xml = xml, idPolicy = ids, work = work)
        val tree = SignatureTree(snapshot, work)
        val signature = tree.elements(snapshot.rootKey).last()
        val verifier =
            DerXadesProfileVerifier(
                tree = tree,
                limits = SignatureOperationLimits(),
                xmlOutputLimit = XmlLimits().maxOutputBytes,
                rsaPolicy = rsaPolicy,
            )
        isReady = true

        return PreparedProfile(verifier, signature, tree)
    }

    fun signed(
        choice: XmlXadesProfile,
        policy: String = "",
        claims: ProfileClaims = ProfileClaims(),
    ): String {
        val properties = properties(choice, policy, claims)
        val data = reference(attributes = """Id="r" URI="#p"""", text = DATA)
        val props =
            reference(attributes = """Type="$PROPERTIES_TYPE" URI="#sp"""", text = properties)
        return signedEnvelope(references = data + props, objects = qualifying(properties))
    }

    fun qualifying(properties: String, extra: String = ""): String =
        """<ds:Object><x:QualifyingProperties xmlns:x="$PROFILE_NS" Target="#s">$properties$extra""" +
            "</x:QualifyingProperties></ds:Object>"

    fun signedEnvelope(
        references: String,
        objects: String,
        keyInfo: String =
            "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>${Base64.encode(der)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
        signatureId: String = """ Id="s"""",
        method: String = SignatureAlgorithms.EXCLUSIVE,
    ): String {
        val info =
            """<ds:SignedInfo xmlns:ds="$DS"><ds:CanonicalizationMethod Algorithm="$method">""" +
                """</ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="${SignatureAlgorithms.ECDSA_SHA256}">""" +
                "</ds:SignatureMethod>$references</ds:SignedInfo>"
        val signature =
            SignatureEcdsaFormat.forCreation(
                signer.sign(info.encodeToByteArray()),
                EcdsaSignatureCurve.P256,
            ) {}
        return """<Envelope>$DATA<ds:Signature xmlns:ds="$DS"$signatureId>$info""" +
            "<ds:SignatureValue>${Base64.encode(signature)}</ds:SignatureValue>" +
            "$keyInfo$objects</ds:Signature></Envelope>"
    }

    fun properties(
        choice: XmlXadesProfile,
        policy: String = "",
        claims: ProfileClaims = ProfileClaims(),
    ): String {
        val isClassic = choice == XmlXadesProfile.CLASSIC_BES
        val element = if (isClassic) "SigningCertificate" else "SigningCertificateV2"
        val issuer =
            if (isClassic) {
                "<x:IssuerSerial><ds:X509IssuerName>CN=$ISSUER</ds:X509IssuerName>" +
                    "<ds:X509SerialNumber>1</ds:X509SerialNumber></x:IssuerSerial>"
            } else {
                ""
            }
        val times =
            claims.signingTimes.joinToString(separator = "") {
                "<x:SigningTime>$it</x:SigningTime>"
            }
        val mime = claims.mimeType?.let { "<x:MimeType>$it</x:MimeType>" }.orEmpty()
        return """<x:SignedProperties xmlns:ds="$DS" xmlns:x="$PROFILE_NS" Id="sp">""" +
            "<x:SignedSignatureProperties>$times" +
            "<x:$element><x:Cert><x:CertDigest>${digest(der)}</x:CertDigest>$issuer</x:Cert></x:$element>$policy" +
            "</x:SignedSignatureProperties><x:SignedDataObjectProperties>" +
            """<x:DataObjectFormat ObjectReference="#r">$mime</x:DataObjectFormat>""" +
            "</x:SignedDataObjectProperties></x:SignedProperties>"
    }

    fun reference(attributes: String, text: String = DATA, transform: String? = null): String {
        val steps =
            transform
                ?.let {
                    """<ds:Transforms><ds:Transform Algorithm="$it"></ds:Transform></ds:Transforms>"""
                }
                .orEmpty()
        return "<ds:Reference $attributes>$steps${digest(text.encodeToByteArray())}</ds:Reference>"
    }

    fun digest(bytes: ByteArray): String {
        val value = CryptographyProvider.Default.get(SHA256).hasher().hashBlocking(bytes)
        return """<ds:DigestMethod Algorithm="${SignatureAlgorithms.SHA256}"></ds:DigestMethod>""" +
            "<ds:DigestValue>${Base64.encode(value)}</ds:DigestValue>"
    }
}

internal data class PreparedProfile(
    val verifier: DerXadesProfileVerifier,
    val signature: XmlNodeKey,
    val tree: SignatureTree,
)
