package kotlinxmlsigner.privatefixtures.multisignature

import java.math.BigInteger
import java.security.PrivateKey
import java.security.interfaces.RSAPublicKey
import java.util.concurrent.atomic.AtomicInteger

/** Abort-only metadata witness; never supplied to a successful JCA signing operation. */
internal class AppendPrivateProbe(private val observed: () -> String = { "RSA" }) : PrivateKey {
    val algorithmReads: AtomicInteger = AtomicInteger()
    val exportReads: AtomicInteger = AtomicInteger()

    override fun getAlgorithm(): String {
        algorithmReads.incrementAndGet()
        return observed()
    }

    override fun getFormat(): String? {
        exportReads.incrementAndGet()
        return null
    }

    override fun getEncoded(): ByteArray? {
        exportReads.incrementAndGet()
        return null
    }
}

/** Stable public metadata delegates to the actual native key; the private handle is unchanged. */
internal class AppendPublicProbe(
    private val original: RSAPublicKey,
    private val observed: () -> Unit,
) : RSAPublicKey by original {
    val modulusReads: AtomicInteger = AtomicInteger()

    override fun getModulus(): BigInteger {
        modulusReads.incrementAndGet()
        observed()
        return original.modulus
    }
}
