package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.Asn1Set
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.parse
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.SHA256

internal fun pathOid(value: String) = ObjectIdentifier(value).encodeToTlv()

internal fun pathName(
    value: String,
    type: String = "2.5.4.3",
    tag: Asn1Element.Tag = Asn1Element.Tag.STRING_UTF8,
): Asn1Sequence {
    val text = Asn1Primitive(tag, value.encodeToByteArray())
    val attribute = Asn1Sequence(listOf(pathOid(type), text))
    return Asn1Sequence(listOf(Asn1Set(listOf(attribute))))
}

internal fun extension(oid: String, value: Asn1Element, critical: Boolean = true): Asn1Sequence {
    val fields =
        listOfNotNull(
            pathOid(oid),
            if (critical) Asn1.Bool(true) else null,
            Asn1.OctetString(value.derEncoded),
        )
    return Asn1Sequence(fields)
}

internal fun caExtension(limit: Int? = null) =
    extension(
        "2.5.29.19",
        Asn1Sequence(listOfNotNull(Asn1.Bool(true), limit?.let { Asn1.Int(it) })),
    )

internal fun pathTime(text: String, tag: Asn1Element.Tag = Asn1Element.Tag.TIME_UTC) =
    Asn1Primitive(tag, text.encodeToByteArray())

internal interface PathSubject {
    val name: String
    val spki: Asn1Element
}

/** Ephemeral certificate issuer. No private key encoding is needed by this fixture. */
internal class PathFixture(override val name: String) : PathSubject {
    private val pair =
        CryptographyProvider.Default.get(ECDSA)
            .keyPairGenerator(EC.Curve.P256)
            .generateKeyBlocking()
    override val spki =
        Asn1Element.parse(pair.publicKey.encodeToByteArrayBlocking(EC.PublicKey.Format.DER))

    fun sign(input: ByteArray): ByteArray =
        pair.privateKey
            .signatureGenerator(SHA256, ECDSA.SignatureFormat.DER)
            .generateSignatureBlocking(input)

    fun issue(
        subject: PathSubject,
        extensions: List<Asn1Element> = emptyList(),
        validity: Asn1Element =
            Asn1Sequence(listOf(pathTime("260101000000Z"), pathTime("270101000000Z"))),
        issuerName: Asn1Element = pathName(name),
        algorithm: Asn1Element = Asn1Sequence(listOf(pathOid("1.2.840.10045.4.3.2"))),
    ): ByteArray {
        val fields =
            listOfNotNull(
                Asn1.ExplicitlyTagged(0uL) { +Asn1.Int(2) },
                Asn1.Int(1),
                algorithm,
                issuerName,
                validity,
                pathName(subject.name),
                subject.spki,
                if (extensions.isEmpty()) {
                    null
                } else {
                    Asn1.ExplicitlyTagged(3uL) { +Asn1Sequence(extensions) }
                },
            )
        val tbs = Asn1Sequence(fields)
        val signature = sign(tbs.derEncoded)
        return Asn1Sequence(listOf(tbs, algorithm, Asn1BitString(signature).encodeToTlv()))
            .derEncoded
    }
}
