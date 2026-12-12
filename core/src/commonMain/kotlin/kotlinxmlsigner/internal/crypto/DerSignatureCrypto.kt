package kotlinxmlsigner.internal.crypto

import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.signature.CreationOperations
import kotlinxmlsigner.internal.signature.ReferenceDigestMethod
import kotlinxmlsigner.internal.signature.SignatureEcdsaFormat
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

private const val MAX_PKCS8_BYTES = 10_240

/** A single operation owns its snapshots. Non-exportable keys stay behind XmlExternalSigner. */
internal class DerSignatureCrypto(
    rsaPolicy: XmlSignatureRsaPolicy = XmlSignatureRsaPolicy(),
    private val primitives: SignaturePrimitives = OptimalSignatures,
    private val limits: SignatureOperationLimits = SignatureOperationLimits(),
    private val checkpoint: () -> Unit,
) : CreationOperations<ByteArray> {
    private val keys = SoftwareKeyPolicy(rsaPolicy, checkpoint)
    private val references = ReferenceDigests(checkpoint = checkpoint)

    override fun digest(canonicalBytes: ByteArray): ByteArray =
        references.digest(Sha2.SHA_256, canonicalSnapshot(canonicalBytes))

    override fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean =
        matchesDigest(
            method = ReferenceDigestMethod.SHA256,
            canonicalBytes = canonicalBytes,
            expected = expected,
        )

    override fun matchesDigest(
        method: ReferenceDigestMethod,
        canonicalBytes: ByteArray,
        expected: ByteArray,
    ): Boolean {
        val input = canonicalSnapshot(canonicalBytes)
        if (expected.size != method.bytes) return false
        return references.matchesDigest(
            method = method,
            canonicalBytes = input,
            expected = expected.copyOf(),
        )
    }

    private fun canonicalSnapshot(input: ByteArray): ByteArray {
        if (input.size > limits.maxCanonicalBytes) {
            rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
        }
        return input.copyOf()
    }

    override fun verify(
        key: ByteArray,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean {
        checkInput(spki = key, input = signedInfo)
        if (signatureValue.size > limits.maxSignatureBytes) {
            rejectSignature(SignatureRejection.VALUE_LIMIT)
        }
        val spki = key.copyOf()
        val input = signedInfo.copyOf()
        val value = signatureValue.copyOf()
        val shape = keys.publicKey(spki, method.isEcdsa)
        val signature = verificationBytes(value, shape)
        val scheme = SignatureScheme(method, shape.curve)
        checkpoint()
        val isValid =
            primitives.verify(
                scheme = scheme,
                spki = spki,
                input = input,
                signature = signature,
                checkpoint = checkpoint,
            )
        checkpoint()
        return isValid
    }

    fun sign(
        pkcs8: ByteArray,
        spki: ByteArray,
        signedInfo: ByteArray,
        method: SignatureMethod,
    ): ByteArray {
        checkInput(spki, signedInfo)
        if (!method.isBaseMethod) {
            rejectSignature(SignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM)
        }
        requireKey(pkcs8.size in 1..MAX_PKCS8_BYTES)
        val publicKey = spki.copyOf()
        val input = signedInfo.copyOf()
        val privateKey = pkcs8.copyOf()
        val shape: PublicKeyShape
        val signature: ByteArray
        val scheme: SignatureScheme
        try {
            shape = keys.publicKey(publicKey, method.isEcdsa)
            if (shape.width > limits.maxSignatureBytes) {
                rejectSignature(SignatureRejection.VALUE_LIMIT)
            }
            keys.matchPrivate(privateKey, shape)
            scheme = SignatureScheme(method, shape.curve)
            checkpoint()
            signature =
                primitives.sign(
                    scheme = scheme,
                    pkcs8 = privateKey,
                    input = input,
                    checkpoint = checkpoint,
                )
        } finally {
            privateKey.fill(0)
        }
        checkpoint()
        val xml = creationBytes(signature, shape)
        val encoded = verificationBytes(xml, shape)
        checkpoint()
        val isValid =
            primitives.verify(
                scheme = scheme,
                spki = publicKey,
                input = input,
                signature = encoded,
                checkpoint = checkpoint,
            )
        checkpoint()
        requireSameKey(isValid)
        return xml
    }

    private fun checkInput(spki: ByteArray, input: ByteArray) {
        requireKey(spki.size in 1..MAX_SPKI_BYTES)
        if (input.size > limits.maxSignedInfoBytes) {
            rejectSignature(SignatureRejection.SIGNED_INFO_LIMIT)
        }
    }

    private fun verificationBytes(value: ByteArray, shape: PublicKeyShape): ByteArray {
        val curve = shape.curve
        if (curve != null) return SignatureEcdsaFormat.forVerification(value, curve, checkpoint)
        if (value.size != shape.width) rejectSignature(SignatureRejection.SIGNATURE_WIDTH)
        return value
    }

    private fun creationBytes(value: ByteArray, shape: PublicKeyShape): ByteArray {
        val curve = shape.curve
        if (curve != null) return SignatureEcdsaFormat.forCreation(value, curve, checkpoint)
        if (value.size != shape.width) {
            rejectSignature(SignatureRejection.SIGNATURE_PROCESSING_FAILURE)
        }
        return value.copyOf()
    }
}
