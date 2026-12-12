package kotlinxmlsigner.evidence.timestamp.response

import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.Asn1Set
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.parse
import dev.whyoleg.cryptography.BinarySize.Companion.bits
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.RSA
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlinxmlsigner.internal.certificate.PathFixture
import kotlinxmlsigner.internal.certificate.PathSubject
import kotlinxmlsigner.internal.certificate.extension
import kotlinxmlsigner.internal.certificate.pathName
import kotlinxmlsigner.internal.crypto.OptimalCryptoPrimitives
import kotlinxmlsigner.internal.crypto.Sha2

private const val DIRECTORY_TAG = 4uL
private const val ISSUER_NAME = "Test CA"

internal data class CmsSubject(override val name: String, override val spki: Asn1Element) :
    PathSubject

internal const val CMS_EC_SHA256 = "1.2.840.10045.4.3.2"
internal const val CMS_RSA_SHA256 = "1.2.840.113549.1.1.11"

internal fun cmsAlgorithm(oid: String, parameters: Asn1Element? = null) =
    Asn1Sequence(listOfNotNull(cmsOid(oid), parameters))

internal fun cmsSki(value: Byte = 1) =
    Asn1Primitive(ResponseDer.context(0uL, isConstructed = false), byteArrayOf(value))

internal fun issuerSid(serial: Int = 1) =
    Asn1Sequence(listOf(pathName(ISSUER_NAME), Asn1.Int(serial)))

internal fun essIssuer(serial: Int = 1) =
    Asn1Sequence(
        listOf(
            Asn1Sequence(listOf(Asn1.ExplicitlyTagged(DIRECTORY_TAG) { +pathName(ISSUER_NAME) })),
            Asn1.Int(serial),
        ),
    )

/** A real signed SET with ephemeral keys. The test CA is never trusted by verification. */
internal class CmsProofFixture {
    val input = CmsFixture()
    val ca = PathFixture(ISSUER_NAME)
    val signer = PathFixture("CMS signer")
    val ski = extension("2.5.29.14", Asn1.OctetString(byteArrayOf(1)), critical = false)
    val certificate = ca.issue(signer, listOf(ski))
    val other = ca.issue(PathFixture("Another signer"), listOf(ski))
    val hash = hash(certificate)
    val ec = cmsAlgorithm(CMS_EC_SHA256)
    val attrs = attributes(hash)
    val signature = signer.sign(Asn1Set(attrs).derEncoded)

    fun hash(bytes: ByteArray): ByteArray =
        checkNotNull(OptimalCryptoPrimitives.digest(Sha2.SHA_256, bytes))

    fun attributes(digest: ByteArray, issuer: Asn1Element? = null): List<Asn1Element> {
        val id = Asn1Sequence(listOfNotNull(Asn1.OctetString(digest), issuer))
        val binding = Asn1Sequence(listOf(Asn1Sequence(listOf(id))))
        return input.attributes.dropLast(1) + listOf(cmsAttribute(ESS_V2_ATTRIBUTE, binding))
    }

    fun token(
        sid: Asn1Element = cmsSki(),
        algorithm: Asn1Element = ec,
        value: ByteArray = signature,
        embedded: ByteArray? = null,
    ) =
        input.token(
            signed = attrs,
            certificates = embedded?.let { listOf(Asn1Element.parse(it)) },
            signatureAlgorithm = algorithm,
            proof = SignerInput(sid, value),
        )

    fun withIssuer(issuer: Asn1Element): ByteArray {
        val signed = attributes(digest = hash, issuer = issuer)
        return input.token(
            signed = signed,
            signatureAlgorithm = ec,
            proof = SignerInput(issuerSid(), signer.sign(Asn1Set(signed).derEncoded)),
        )
    }
}

internal class RsaProofFixture(fixture: CmsProofFixture) {
    private val rsa = CryptographyProvider.Default.get(RSA.PKCS1)
    private val width = 2048.bits
    private val pair = rsa.keyPairGenerator(keySize = width, digest = SHA256).generateKeyBlocking()
    private val spki = pair.publicKey.encodeToByteArrayBlocking(RSA.PublicKey.Format.DER)
    val certificate = fixture.ca.issue(CmsSubject("RSA signer", Asn1Element.parse(spki)))
    private val signed = fixture.attributes(fixture.hash(certificate))
    private val input = fixture.input
    val signature =
        pair.privateKey.signatureGenerator().generateSignatureBlocking(Asn1Set(signed).derEncoded)

    fun token(algorithm: Asn1Element = cmsAlgorithm(RSA_OID), value: ByteArray = signature) =
        input.token(
            signed = signed,
            signatureAlgorithm = algorithm,
            proof = SignerInput(issuerSid(), value),
        )
}
