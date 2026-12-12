package kotlinxmlsigner.internal.certificate

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Primitive
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.encoding.Asn1
import at.asitplus.awesn1.encoding.parse
import dev.whyoleg.cryptography.BinarySize.Companion.bits
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.RSA
import dev.whyoleg.cryptography.algorithms.SHA256

private const val CA_NAME = "Direct CRL issuer"
private const val SERIAL = 128
private const val NUMBER = 0xABCD
private const val HOLD: Byte = 6
private const val EXTENSIONS_TAG = 3uL

/** Signs both the target and its list with one ephemeral RSA key, without exporting the key. */
internal class DirectCrlFixture(issuerName: String = CA_NAME) {
    private val width = 2048.bits
    private val pair =
        CryptographyProvider.Default.get(RSA.PKCS1)
            .keyPairGenerator(keySize = width, digest = SHA256)
            .generateKeyBlocking()
    val spki = Asn1Element.parse(pair.publicKey.encodeToByteArrayBlocking(RSA.PublicKey.Format.DER))
    private val nil = Asn1Primitive(Asn1Element.Tag.NULL, byteArrayOf())
    private val algorithm = Asn1Sequence(listOf(pathOid("1.2.840.113549.1.1.11"), nil))
    val name = pathName(issuerName)
    private val validity =
        Asn1Sequence(listOf(pathTime("260101000000Z"), pathTime("270101000000Z")))
    private val signing = Asn1BitString(false, false, false, false, false, true, true)
    val issuer = issueCa(signing)
    val target =
        certificate(
            serial = SERIAL,
            subject = pathName("CRL target"),
            publicKey = PathFixture("Target").spki,
        )
    val list = signedList()

    fun issueCa(usage: Asn1BitString?, isCa: Boolean = true): ByteArray {
        val extensions =
            listOfNotNull(
                if (isCa) caExtension() else null,
                usage?.let { extension("2.5.29.15", it.encodeToTlv()) },
            )
        return certificate(serial = 1, subject = name, publicKey = spki, extensions = extensions)
    }

    fun signedList(
        entryTime: String? = "260501115959Z",
        next: String? = "260502120000Z",
        number: Int? = NUMBER,
    ): ByteArray {
        val fields =
            listOfNotNull(
                Asn1.Int(1),
                algorithm,
                name,
                pathTime("260501120000Z"),
                next?.let { pathTime(it) },
                entryTime?.let { Asn1Sequence(listOf(heldEntry(it))) },
                number?.let { serial ->
                    val value = extension("2.5.29.20", Asn1.Int(serial), critical = false)
                    Asn1.ExplicitlyTagged(0uL) { +Asn1Sequence(listOf(value)) }
                },
            )
        return signed(Asn1Sequence(fields))
    }

    private fun heldEntry(date: String): Asn1Sequence {
        val code = Asn1Primitive(Asn1Element.Tag.ENUM, byteArrayOf(HOLD))
        val reason = extension("2.5.29.21", code, critical = false)
        return Asn1Sequence(listOf(Asn1.Int(SERIAL), pathTime(date), Asn1Sequence(listOf(reason))))
    }

    fun certificate(
        serial: Int,
        subject: Asn1Element,
        publicKey: Asn1Element,
        extensions: List<Asn1Element> = emptyList(),
    ): ByteArray {
        val fields =
            listOfNotNull(
                Asn1.ExplicitlyTagged(0uL) { +Asn1.Int(2) },
                Asn1.Int(serial),
                algorithm,
                name,
                validity,
                subject,
                publicKey,
                if (extensions.isEmpty()) {
                    null
                } else {
                    Asn1.ExplicitlyTagged(EXTENSIONS_TAG) { +Asn1Sequence(extensions) }
                },
            )
        return signed(Asn1Sequence(fields))
    }

    fun sign(body: Asn1Sequence): ByteArray =
        pair.privateKey.signatureGenerator().generateSignatureBlocking(body.derEncoded)

    private fun signed(body: Asn1Sequence): ByteArray {
        val signature = sign(body)
        return Asn1Sequence(listOf(body, algorithm, Asn1BitString(signature).encodeToTlv()))
            .derEncoded
    }
}
