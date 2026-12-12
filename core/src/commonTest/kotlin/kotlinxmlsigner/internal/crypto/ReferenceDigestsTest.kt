package kotlinxmlsigner.internal.crypto

import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection

private const val PROVIDER_DETAIL = "private detail"

internal class ReferenceDigestsTest {
    @Test
    fun knownAnswers() {
        val input = "abc".encodeToByteArray()
        val hashes = ReferenceDigests {}
        val expected =
            mapOf(
                Sha2.SHA_256 to "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                Sha2.SHA_384 to
                    "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
                Sha2.SHA_512 to
                    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            )
        for ((algorithm, hex) in expected) {
            val result = hashes.digest(algorithm, input)
            assertEquals(expected = algorithm.bytes, actual = result.size)
            assertContentEquals(expected = hex.hexToByteArray(), actual = result)
        }
        val digest = expected.getValue(Sha2.SHA_256).hexToByteArray()
        assertTrue(hashes.matchesDigest(canonicalBytes = input, expected = digest))
        assertFalse(
            hashes.matchesDigest(
                canonicalBytes = input,
                expected = digest.copyOf(digest.lastIndex),
            ),
        )
        for (position in digest.indices) {
            val changed = digest.copyOf()
            changed[position] = changed[position].inc()
            assertFalse(hashes.matchesDigest(canonicalBytes = input, expected = changed))
        }
    }

    @Test
    fun rejectsBrokenProviders() {
        assertProviderError(SignatureRejection.ALGORITHM_UNAVAILABLE) { _, _ -> null }
        assertProviderError(SignatureRejection.PROVIDER_FAILURE) { hash, _ ->
            ByteArray(hash.bytes - 1)
        }
        assertProviderError(SignatureRejection.PROVIDER_FAILURE) { _, _ -> error(PROVIDER_DETAIL) }
    }

    @Test
    fun preservesAbort() {
        val cancelled = CancellationException()
        val failed = AssertionError()
        for (cause in listOf(cancelled, IllegalStateException(cancelled))) {
            val boundary = ReferenceDigests(CryptoPrimitives { _, _ -> throw cause }) {}
            val actual =
                assertFailsWith<CancellationException> {
                    boundary.digest(Sha2.SHA_256, byteArrayOf())
                }
            assertSame(expected = cancelled, actual = actual)
        }
        val fatal =
            ReferenceDigests(CryptoPrimitives { _, _ -> throw IllegalStateException(failed) }) {}
        val actual = assertFailsWith<AssertionError> { fatal.digest(Sha2.SHA_256, byteArrayOf()) }
        assertSame(expected = failed, actual = actual)
    }

    @Test
    fun boundsCauseTraversal() {
        val wrapperCount = 32
        var error = IllegalStateException(PROVIDER_DETAIL)
        repeat(wrapperCount) { error = IllegalStateException(error) }
        assertProviderError(SignatureRejection.PROVIDER_FAILURE) { _, _ -> throw error }
    }

    @Test
    fun cancellationAtEachBoundary() {
        for (stop in 1..2) {
            var calls = 0
            var checks = 0
            val provider = CryptoPrimitives { hash, _ ->
                calls++
                ByteArray(hash.bytes)
            }
            val boundary =
                ReferenceDigests(provider) {
                    if (++checks == stop) throw CancellationException()
                }
            assertFailsWith<CancellationException> { boundary.digest(Sha2.SHA_384, byteArrayOf()) }
            assertEquals(expected = stop - 1, actual = calls)
        }
    }

    private fun assertProviderError(reason: SignatureRejection, provider: CryptoPrimitives) {
        val boundary = ReferenceDigests(provider) {}
        val failure =
            assertFailsWith<SignatureOperationException> {
                boundary.digest(Sha2.SHA_512, byteArrayOf())
            }
        assertEquals(expected = reason, actual = failure.reason)
        assertNull(failure.cause)
        assertFalse(failure.message.orEmpty().contains(PROVIDER_DETAIL))
    }
}
