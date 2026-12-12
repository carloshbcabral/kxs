package kotlinxmlsigner.internal.crypto

import java.security.SecureRandom

private val random: SecureRandom by lazy(::SecureRandom)

internal actual fun secureRandomBytes(size: Int): ByteArray =
    secureRandomBuffer(size) { random.nextBytes(it) }
