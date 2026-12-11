package kotlinxmlsigner.privatefixtures.detached

import java.security.PrivateKey
import java.util.concurrent.atomic.AtomicInteger

/** A preflight counter; touching any private handle property is a test failure. */
internal class UnavailableDetachedKey : PrivateKey {
    val reads: AtomicInteger = AtomicInteger()

    override fun getAlgorithm(): String = unavailable()

    override fun getFormat(): String? = unavailable()

    override fun getEncoded(): ByteArray? = unavailable()

    private fun unavailable(): Nothing {
        reads.incrementAndGet()
        throw AssertionError("Detached preflight must stop before private-key access.")
    }
}
