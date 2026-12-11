package kotlinxmlsigner.privatefixtures.creationpreflight

import java.math.BigInteger
import java.security.interfaces.RSAPrivateKey
import java.util.concurrent.atomic.AtomicInteger

/** Software-JCA test proxy only. It is neither a product key requirement nor a hardware key. */
internal class CountingRsaPrivateKey(private val delegate: RSAPrivateKey) : RSAPrivateKey {
    private val modulusReads = AtomicInteger()
    private val exponentReads = AtomicInteger()
    private val encodingReads = AtomicInteger()
    private val metadataReads = AtomicInteger()

    val mathematicalAccesses: Int
        get() = modulusReads.get() + exponentReads.get()

    val encodingAccesses: Int
        get() = encodingReads.get()

    val metadataAccesses: Int
        get() = metadataReads.get()

    override fun getModulus(): BigInteger {
        modulusReads.incrementAndGet()
        return delegate.modulus
    }

    override fun getPrivateExponent(): BigInteger {
        exponentReads.incrementAndGet()
        return delegate.privateExponent
    }

    override fun getAlgorithm(): String {
        metadataReads.incrementAndGet()
        return "RSA"
    }

    override fun getFormat(): String? {
        metadataReads.incrementAndGet()
        return null
    }

    override fun getEncoded(): ByteArray? {
        encodingReads.incrementAndGet()
        return null
    }
}
