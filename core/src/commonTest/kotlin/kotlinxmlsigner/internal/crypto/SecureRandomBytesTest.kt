package kotlinxmlsigner.internal.crypto

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

internal class SecureRandomBytesTest {
    @Test
    fun rejectsNegativeSizes() {
        assertFailsWith<IllegalArgumentException> { secureRandomBytes(-1) }
    }

    @Test
    fun skipsEmptyRequests() {
        assertContentEquals(expected = byteArrayOf(), actual = secureRandomBytes(0))
        assertContentEquals(
            expected = byteArrayOf(),
            actual = secureRandomBuffer(0) { error("Unexpected draw.") },
        )
    }

    @Test
    fun returnsRequestedSize() {
        val chunkSize = 256
        for (size in listOf(1, chunkSize - 1, chunkSize, chunkSize + 1)) {
            assertEquals(expected = size, actual = secureRandomBytes(size).size)
        }
    }

    @Test
    fun returnsIndependentBuffers() {
        val size = 32
        val first = secureRandomBytes(size)
        val second = secureRandomBytes(size)
        // Catch a repeated or untouched buffer. This is not a statistical test of the provider.
        assertFalse(first.contentEquals(second))
        val snapshot = second.copyOf()
        first.fill(0)
        assertContentEquals(expected = snapshot, actual = second)
    }

    @Test
    fun propagatesProviderFailure() {
        assertFailsWith<IllegalStateException> {
            secureRandomBuffer(1) { error("Provider unavailable.") }
        }
    }
}
