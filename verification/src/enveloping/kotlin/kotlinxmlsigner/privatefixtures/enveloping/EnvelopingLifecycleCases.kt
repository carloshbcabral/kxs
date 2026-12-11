package kotlinxmlsigner.privatefixtures.enveloping

import java.math.BigInteger
import java.security.KeyPair
import java.security.interfaces.RSAPrivateKey
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinxmlsigner.XmlEnvelopingSignatureOptions
import kotlinxmlsigner.XmlSignatureAlgorithm

internal class EnvelopingLifecycleCases(private val fixture: EnvelopingFixture) {
    suspend fun wrongKeys(): Unit {
        val pair = fixture.keys(ENVELOPING_RSA_KEY_ROLE)
        val other = fixture.keys("RSA_2048_02")
        val wrong =
            fixture.creator.createEnveloping(
                xml = ENVELOPING_EMPTY_XML,
                privateKey = pair.private,
                publicKey = other.public,
                options = XmlEnvelopingSignatureOptions(OBJECT_ID),
                idPolicy = fixture.policy,
            )
        check(rejection(wrong) == "SIGNATURE.SIGNATURE_PROCESSING_FAILURE")
        fixture.record("EE085", "SIGNATURE.SIGNATURE_PROCESSING_FAILURE")
        val sentinel = UnavailableEnvelopingKey()
        val family =
            fixture.creator.createEnveloping(
                xml = ENVELOPING_EMPTY_XML,
                privateKey = sentinel,
                publicKey = pair.public,
                options =
                    XmlEnvelopingSignatureOptions(OBJECT_ID, XmlSignatureAlgorithm.ECDSA_SHA256),
                idPolicy = fixture.policy,
            )
        check(rejection(family) == "SIGNATURE.KEY_TYPE" && sentinel.reads.get() == 0)
        fixture.record("EE086", "SIGNATURE.KEY_TYPE")
    }

    suspend fun cancelledBeforeStart(): Unit = coroutineScope {
        var hasReturned = false
        val operation = launch {
            cancel()
            fixture.create(fixture.keys(ENVELOPING_RSA_KEY_ROLE), fixture.xml("a"))
            hasReturned = true
        }
        operation.join()
        check(operation.isCancelled && !hasReturned)
        fixture.record("EE087", "CANCELLED_NO_RESULT")
    }

    suspend fun cancelledDuringKeyAccess(): Unit = coroutineScope {
        val expected = CancellationException("Synthetic enveloping private-key cancellation.")
        val key = CancellingEnvelopingKey(expected)
        val hasReturned = AtomicBoolean()
        val completion = AtomicReference<Throwable?>()
        val operation = async {
            fixture.creator.createEnveloping(
                xml = ENVELOPING_EMPTY_XML,
                privateKey = key,
                publicKey = fixture.keys(ENVELOPING_RSA_KEY_ROLE).public,
                options = XmlEnvelopingSignatureOptions(OBJECT_ID),
                idPolicy = fixture.policy,
            )
            hasReturned.set(true)
        }
        operation.invokeOnCompletion { cause -> completion.set(cause) }
        operation.join()
        check(operation.isCancelled && completion.get() === expected)
        check(key.reads.get() > 0 && !hasReturned.get())
        fixture.record("EE088", "KEY_ACCESS_SAME_CANCELLATION_NO_XML")
    }

    suspend fun concurrent(): Unit = coroutineScope {
        val pair = fixture.keys(ENVELOPING_RSA_KEY_ROLE)
        val operations =
            (1..CONCURRENT_OPERATIONS).map {
                async {
                    val created = fixture.create(pair, fixture.xml("b"))
                    fixture.valid(fixture.verify(created.xml, pair.public, "b"))
                    created.xml
                }
            }
        val results = operations.map { it.await() }
        check(results.distinct().size == 1)
        for (offset in results.indices) {
            fixture.record(
                "EE" +
                    (FIRST_CONCURRENT + offset).toString().padStart(ENVELOPING_CASE_ID_WIDTH, '0'),
                "SHARED_FACADES_FRESH_OPERATION",
            )
        }
    }

    suspend fun keystore(key: (suspend () -> KeyPair)?): Unit {
        if (key == null) {
            fixture.record("EE092", "NEX_ANDROID_KEYSTORE")
            return
        }
        val pair = key()
        check(pair.private.encoded == null)
        val created = fixture.create(pair, fixture.xml("b"))
        fixture.valid(fixture.verify(created.xml, pair.public, "b"))
        fixture.record("EE092", "ANDROID_KEYSTORE_ENVELOPING_VALID")
    }

    private companion object {
        const val CONCURRENT_OPERATIONS: Int = 3
        const val FIRST_CONCURRENT: Int = 89
    }
}

private class CancellingEnvelopingKey(private val cancellation: CancellationException) :
    RSAPrivateKey {
    val reads: AtomicInteger = AtomicInteger()

    override fun getAlgorithm(): String = "RSA"

    override fun getFormat(): String? = null

    override fun getEncoded(): ByteArray? = null

    override fun getModulus(): BigInteger = cancelled()

    override fun getPrivateExponent(): BigInteger = cancelled()

    private fun cancelled(): Nothing {
        reads.incrementAndGet()
        throw cancellation
    }
}
