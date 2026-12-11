package kotlinxmlsigner.evidence.certificate

import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PublicKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.X509EncodedKeySpec

/** The platform decodes EC points; the library compares complete named-domain parameters. */
internal object PathEcKeyPolicy {
    fun agreement(native: NativeEcPathKey, key: PublicKey, checkpoint: () -> Unit) {
        if (key !is ECPublicKey) rejectPath(OfflinePathStatus.DISALLOWED_KEY)
        checkpoint()
        val parameters = AlgorithmParameters.getInstance("EC")
        parameters.init(ECGenParameterSpec(native.curveName))
        val expected = parameters.getParameterSpec(ECParameterSpec::class.java)
        val actual = key.params ?: rejectPath(OfflinePathStatus.DISALLOWED_KEY)
        if (!sameDomain(actual, expected)) rejectPath(OfflinePathStatus.DISALLOWED_KEY)
        checkpoint()
        val decoded = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(native.spki))
        if (decoded !is ECPublicKey || decoded.w != key.w) {
            rejectPath(OfflinePathStatus.DISALLOWED_KEY)
        }
        val decodedParameters = decoded.params ?: rejectPath(OfflinePathStatus.DISALLOWED_KEY)
        if (!sameDomain(decodedParameters, expected)) {
            rejectPath(OfflinePathStatus.DISALLOWED_KEY)
        }
        checkpoint()
    }

    private fun sameDomain(actual: ECParameterSpec, expected: ECParameterSpec): Boolean =
        actual.curve == expected.curve &&
            actual.generator == expected.generator &&
            actual.order == expected.order &&
            actual.cofactor == expected.cofactor
}
