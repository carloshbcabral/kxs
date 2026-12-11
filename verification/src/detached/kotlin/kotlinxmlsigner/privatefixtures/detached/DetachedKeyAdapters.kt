package kotlinxmlsigner.privatefixtures.detached

import java.math.BigInteger
import java.security.KeyPair
import java.security.PrivateKey
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.util.concurrent.atomic.AtomicInteger

/** Cancellation-only private metadata spy; it must abort before provider signing. */
internal class ObservedDetachedRsaKey(
    private val delegate: RSAPrivateKey,
    private val algorithmObserved: () -> Unit,
) : RSAPrivateKey {
    val algorithmReads: AtomicInteger = AtomicInteger()
    val exportReads: AtomicInteger = AtomicInteger()

    override fun getAlgorithm(): String {
        algorithmReads.incrementAndGet()
        algorithmObserved()
        return "RSA"
    }

    override fun getFormat(): String? {
        exportReads.incrementAndGet()
        return null
    }

    override fun getEncoded(): ByteArray? {
        exportReads.incrementAndGet()
        return null
    }

    override fun getModulus(): BigInteger = delegate.modulus

    override fun getPrivateExponent(): BigInteger = delegate.privateExponent
}

internal fun observedDetachedRsa(pair: KeyPair, observed: () -> Unit): ObservedDetachedRsaKey {
    val privateKey = pair.private
    check(privateKey is RSAPrivateKey)
    return ObservedDetachedRsaKey(delegate = privateKey, algorithmObserved = observed)
}

/** Public metadata observation retains the platform's original private-key handle. */
internal class ObservedDetachedRsaPublic(
    private val delegate: RSAPublicKey,
    private val modulusObserved: () -> Unit,
) : RSAPublicKey by delegate {
    val modulusReads: AtomicInteger = AtomicInteger()

    override fun getModulus(): BigInteger {
        modulusReads.incrementAndGet()
        modulusObserved()
        return delegate.modulus
    }
}

internal fun observedDetachedRsaPublic(
    pair: KeyPair,
    observed: () -> Unit,
): ObservedDetachedRsaPublic {
    val publicKey = pair.public
    check(publicKey is RSAPublicKey)
    return ObservedDetachedRsaPublic(delegate = publicKey, modulusObserved = observed)
}

internal class WrongFamilyDetachedKey : PrivateKey {
    val algorithmReads: AtomicInteger = AtomicInteger()
    val exportReads: AtomicInteger = AtomicInteger()

    override fun getAlgorithm(): String {
        algorithmReads.incrementAndGet()
        return "EC"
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
