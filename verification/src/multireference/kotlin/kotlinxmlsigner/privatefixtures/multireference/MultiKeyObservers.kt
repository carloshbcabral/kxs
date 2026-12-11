package kotlinxmlsigner.privatefixtures.multireference

import java.math.BigInteger
import java.security.PrivateKey
import java.security.interfaces.RSAPublicKey
import java.util.concurrent.atomic.AtomicInteger

/** Only rejected or cancelled pre-JCA paths use this private metadata spy. */
internal class MultiPrivateProbe(private val observed: () -> String = { "RSA" }) : PrivateKey {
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

/** Stable public parameters are delegated; successful signing retains the native private key. */
internal class MultiPublicProbe(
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
