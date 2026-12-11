package kotlinxmlsigner.privatefixtures.ecengine

import java.security.KeyPair
import java.security.PublicKey
import kotlinxmlsigner.XmlEnvelopedSignatureOptions
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureCreationRejected
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSignatureVerifier

internal class EngineRejectionCases(
    private val key: KeyPair,
    private val xml: String,
    private val record: (String) -> Unit,
) {
    private val verifier = XmlSignatureVerifier()

    suspend fun run(): Unit {
        val invalid = verifier.verify(xml, ecKey(256).public, requirement())
        check(invalid is XmlSignatureChecked)
        check(invalid.signature == XmlSignatureCheckState.INVALID && invalid.payload == null)
        check(invalid.references.all { it.state == XmlSignatureCheckState.NOT_EVALUATED })
        record("INVALID_MATH_NO_REFERENCE_OR_PAYLOAD")
        reject(xml, rsaKey().public, XmlSignatureRejection.KEY_TYPE)
        val raw = rawSignature(xml)
        reject(
            withSignature(xml, raw.copyOf(raw.size - 1)),
            key.public,
            XmlSignatureRejection.SIGNATURE_ENCODING,
        )
        reject(
            withSignature(xml, nativeSignature(key, SHA256_BITS, byteArrayOf(1))),
            key.public,
            XmlSignatureRejection.SIGNATURE_ENCODING,
        )
        reject(
            withSignature(xml, ByteArray(raw.size)),
            key.public,
            XmlSignatureRejection.SIGNATURE_ENCODING,
        )
        reject(
            xml.replace(oldValue = "ecdsa-sha256", newValue = "ecdsa-sha1"),
            key.public,
            XmlSignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM,
        )
        val parameterized =
            xml.replace(
                oldValue = """ecdsa-sha256"></""",
                newValue = """ecdsa-sha256"><ds:Unknown xmlns:ds="$DS"/></""",
            )
        check(parameterized != xml)
        reject(parameterized, key.public, XmlSignatureRejection.UNSUPPORTED_PARAMETERS)
        val limited =
            XmlSignatureVerifier(signatureLimits = XmlSignatureLimits(maxSignatureBytes = 63))
        requireRejected(
            limited.verify(xml, key.public, requirement()),
            XmlSignatureRejection.VALUE_LIMIT,
        )
        record("RAW_SIGNATURE_LIMIT_BEFORE_VERIFY")
    }

    private suspend fun reject(
        source: String,
        publicKey: PublicKey,
        reason: XmlSignatureRejection,
    ): Unit {
        requireRejected(verifier.verify(source, publicKey, requirement()), reason)
        record(reason.name)
    }

    suspend fun wrongPair(): Unit {
        val other = ecKey(256)
        val result =
            XmlSignatureCreator()
                .createEnveloped(
                    xml = SOURCE,
                    privateKey = key.private,
                    publicKey = other.public,
                    options =
                        XmlEnvelopedSignatureOptions(
                            signatureAlgorithm = XmlSignatureAlgorithm.ECDSA_SHA256,
                        ),
                )
        check(result is XmlSignatureCreationRejected)
        record("WRONG_PAIR_NO_XML")
    }
}

private const val SHA256_BITS: Int = 256
