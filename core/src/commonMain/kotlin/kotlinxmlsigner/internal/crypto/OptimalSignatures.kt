package kotlinxmlsigner.internal.crypto

import dev.whyoleg.cryptography.CryptographyAlgorithm
import dev.whyoleg.cryptography.CryptographyAlgorithmId
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.RSA
import kotlinxmlsigner.internal.signature.EcdsaSignatureCurve
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.rejectSignature

/** The key determines the named curve independently of the signature method's digest. */
internal data class SignatureScheme(val digest: Sha2, val curve: EcdsaSignatureCurve?) {
    constructor(
        method: SignatureMethod,
        curve: EcdsaSignatureCurve?,
    ) : this(
        when (method) {
            SignatureMethod.RSA_SHA256,
            SignatureMethod.ECDSA_SHA256 -> Sha2.SHA_256
            SignatureMethod.RSA_SHA384,
            SignatureMethod.ECDSA_SHA384 -> Sha2.SHA_384
            SignatureMethod.RSA_SHA512,
            SignatureMethod.ECDSA_SHA512 -> Sha2.SHA_512
        },
        curve,
    ) {
        if (method.isEcdsa != (curve != null)) rejectSignature(SignatureRejection.KEY_TYPE)
    }
}

/** Accepts validated key snapshots and the original signed bytes. ECDSA signatures use DER. */
internal interface SignaturePrimitives {
    fun sign(
        scheme: SignatureScheme,
        pkcs8: ByteArray,
        input: ByteArray,
        checkpoint: () -> Unit,
    ): ByteArray

    fun verify(
        scheme: SignatureScheme,
        spki: ByteArray,
        input: ByteArray,
        signature: ByteArray,
        checkpoint: () -> Unit,
    ): Boolean
}

/** The caller owns dispatch, input policy and the conversion between XML and provider formats. */
internal object OptimalSignatures : SignaturePrimitives {
    override fun sign(
        scheme: SignatureScheme,
        pkcs8: ByteArray,
        input: ByteArray,
        checkpoint: () -> Unit,
    ): ByteArray {
        val hash = scheme.digest.algorithmId()
        val curve = scheme.curve
        val generator =
            if (curve == null) {
                val rsa = algorithm(RSA.PKCS1, checkpoint)
                val key =
                    providerCall(SignatureRejection.KEY_UNUSABLE, checkpoint) {
                        rsa.privateKeyDecoder(hash)
                            .decodeFromByteArrayBlocking(RSA.PrivateKey.Format.DER, pkcs8)
                    }
                providerCall(SignatureRejection.PROVIDER_FAILURE, checkpoint) {
                    key.signatureGenerator()
                }
            } else {
                val ec = algorithm(ECDSA, checkpoint)
                val key =
                    providerCall(SignatureRejection.KEY_UNUSABLE, checkpoint) {
                        ec.privateKeyDecoder(curve.namedCurve())
                            .decodeFromByteArrayBlocking(EC.PrivateKey.Format.DER, pkcs8)
                    }
                providerCall(SignatureRejection.PROVIDER_FAILURE, checkpoint) {
                    key.signatureGenerator(hash, ECDSA.SignatureFormat.DER)
                }
            }
        return providerCall(SignatureRejection.SIGNATURE_PROCESSING_FAILURE, checkpoint) {
            generator.generateSignatureBlocking(input)
        }
    }

    override fun verify(
        scheme: SignatureScheme,
        spki: ByteArray,
        input: ByteArray,
        signature: ByteArray,
        checkpoint: () -> Unit,
    ): Boolean {
        val hash = scheme.digest.algorithmId()
        val curve = scheme.curve
        val verifier =
            if (curve == null) {
                val rsa = algorithm(RSA.PKCS1, checkpoint)
                val key =
                    providerCall(SignatureRejection.KEY_UNUSABLE, checkpoint) {
                        rsa.publicKeyDecoder(hash)
                            .decodeFromByteArrayBlocking(RSA.PublicKey.Format.DER, spki)
                    }
                providerCall(SignatureRejection.PROVIDER_FAILURE, checkpoint) {
                    key.signatureVerifier()
                }
            } else {
                val ec = algorithm(ECDSA, checkpoint)
                val key =
                    providerCall(SignatureRejection.KEY_UNUSABLE, checkpoint) {
                        ec.publicKeyDecoder(curve.namedCurve())
                            .decodeFromByteArrayBlocking(EC.PublicKey.Format.DER, spki)
                    }
                providerCall(SignatureRejection.PROVIDER_FAILURE, checkpoint) {
                    key.signatureVerifier(hash, ECDSA.SignatureFormat.DER)
                }
            }
        return providerCall(SignatureRejection.SIGNATURE_PROCESSING_FAILURE, checkpoint) {
            verifier.tryVerifySignatureBlocking(input, signature)
        }
    }

    /** Require a provider round trip for every certificate key, including the end entity. */
    fun checkPublicKey(spki: ByteArray, shape: PublicKeyShape, checkpoint: () -> Unit) {
        val curve = shape.curve
        val encoded =
            if (curve == null) {
                val rsa = algorithm(RSA.PKCS1, checkpoint)
                providerCall(SignatureRejection.KEY_UNUSABLE, checkpoint) {
                    rsa.publicKeyDecoder(Sha2.SHA_256.algorithmId())
                        .decodeFromByteArrayBlocking(RSA.PublicKey.Format.DER, spki)
                        .encodeToByteArrayBlocking(RSA.PublicKey.Format.DER)
                }
            } else {
                val ec = algorithm(ECDSA, checkpoint)
                providerCall(SignatureRejection.KEY_UNUSABLE, checkpoint) {
                    ec.publicKeyDecoder(curve.namedCurve())
                        .decodeFromByteArrayBlocking(EC.PublicKey.Format.DER, spki)
                        .encodeToByteArrayBlocking(EC.PublicKey.Format.DER)
                }
            }
        requireKey(encoded.contentEquals(spki))
    }

    private fun EcdsaSignatureCurve.namedCurve(): EC.Curve =
        when (this) {
            EcdsaSignatureCurve.P256 -> EC.Curve.P256
            EcdsaSignatureCurve.P384 -> EC.Curve.P384
            EcdsaSignatureCurve.P521 -> EC.Curve.P521
        }

    private fun <A : CryptographyAlgorithm> algorithm(
        id: CryptographyAlgorithmId<A>,
        checkpoint: () -> Unit,
    ): A =
        providerCall(SignatureRejection.PROVIDER_FAILURE, checkpoint) {
            CryptographyProvider.Default.getOrNull(id)
        } ?: rejectSignature(SignatureRejection.ALGORITHM_UNAVAILABLE)

    private inline fun <T> providerCall(
        reason: SignatureRejection,
        checkpoint: () -> Unit,
        operation: () -> T,
    ): T {
        checkpoint()
        val result = primitiveResult(reason, operation)
        checkpoint()
        return result
    }
}
