package kotlinxmlsigner.privatefixtures.ecengine

import java.math.BigInteger
import java.security.interfaces.ECPublicKey
import java.security.spec.ECFieldFp
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.EllipticCurve
import java.util.concurrent.CancellationException
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy

internal class EngineKeyCases(private val key: ECPublicKey, private val record: (String) -> Unit) {
    private val crypto = JcaSignatureCrypto(SignatureRsaPolicy()) {}

    fun parameters(): Unit {
        val parameters = key.params
        val curve = parameters.curve
        reject(changed(parameters, order = parameters.order.subtract(BigInteger.ONE)))
        reject(changed(parameters, cofactor = parameters.cofactor + 1))
        reject(changed(parameters, generator = ECPoint(BigInteger.ONE, BigInteger.ONE)))
        reject(
            changed(
                parameters,
                curve = EllipticCurve(curve.field, curve.a.subtract(BigInteger.ONE), curve.b),
            ),
        )
        reject(
            changed(
                parameters,
                curve = EllipticCurve(curve.field, curve.a, curve.b.subtract(BigInteger.ONE)),
            ),
        )
        rejectPoint(ECPoint.POINT_INFINITY)
        rejectPoint(ECPoint((curve.field as ECFieldFp).p, BigInteger.ONE))
    }

    fun aborts(): Unit {
        val runtime = IllegalStateException(SYNTHETIC)
        val rejected = capture {
            crypto.verify(
                key = ObservedEcKey(key, { throw runtime }),
                signedInfo = byteArrayOf(1),
                signatureValue = ByteArray(EC_RAW_BYTES),
                method = SignatureMethod.ECDSA_SHA256,
            )
        }
        check(
            rejected is SignatureOperationException &&
                rejected.reason == SignatureRejection.PROVIDER_FAILURE,
        )
        record("HOSTILE_PARAMS_TYPED_PROVIDER_FAILURE")
        val cancellation = CancellationException(SYNTHETIC)
        val fatal = LinkageError(SYNTHETIC)
        for (failure in
            listOf(cancellation, RuntimeException(cancellation), fatal, RuntimeException(fatal))) {
            val actual = capture {
                crypto.verify(
                    key = ObservedEcKey(key, { throw failure }),
                    signedInfo = byteArrayOf(1),
                    signatureValue = ByteArray(EC_RAW_BYTES),
                    method = SignatureMethod.ECDSA_SHA256,
                )
            }
            val expected =
                if (failure is RuntimeException && failure !== cancellation) {
                    failure.cause
                } else {
                    failure
                }
            check(actual === expected)
            record("SAME_ABORT_PRESERVED")
        }
    }

    private fun reject(parameters: ECParameterSpec): Unit =
        rejectKey(ObservedEcKey(key, { parameters }))

    private fun rejectPoint(point: ECPoint): Unit =
        rejectKey(ObservedEcKey(key, { key.params }, point))

    private fun rejectKey(supplied: ECPublicKey): Unit {
        val failure = capture {
            crypto.verify(
                key = supplied,
                signedInfo = byteArrayOf(1),
                signatureValue = ByteArray(EC_RAW_BYTES),
                method = SignatureMethod.ECDSA_SHA256,
            )
        }
        check(
            failure is SignatureOperationException &&
                failure.reason == SignatureRejection.KEY_UNUSABLE,
        )
        record("ALTERED_PUBLIC_PARAMETERS_REJECTED")
    }
}

private fun changed(
    source: ECParameterSpec,
    curve: EllipticCurve = source.curve,
    generator: ECPoint = source.generator,
    order: BigInteger = source.order,
    cofactor: Int = source.cofactor,
): ECParameterSpec = ECParameterSpec(curve, generator, order, cofactor)

private class ObservedEcKey(
    private val delegate: ECPublicKey,
    private val parameters: () -> ECParameterSpec,
    private val point: ECPoint = delegate.w,
) : ECPublicKey {
    override fun getParams(): ECParameterSpec = parameters()

    override fun getW(): ECPoint = point

    override fun getAlgorithm(): String = delegate.algorithm

    override fun getFormat(): String = delegate.format

    override fun getEncoded(): ByteArray = delegate.encoded
}

@Suppress("TooGenericExceptionCaught")
internal fun capture(action: () -> Unit): Throwable =
    try {
        action()
        error("Expected a controlled failure.")
    } catch (failure: Throwable) {
        failure
    }

private const val SYNTHETIC: String = "synthetic"
