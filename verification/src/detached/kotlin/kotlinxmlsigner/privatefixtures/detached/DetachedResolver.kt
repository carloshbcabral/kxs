package kotlinxmlsigner.privatefixtures.detached

import java.util.concurrent.atomic.AtomicInteger
import kotlinxmlsigner.XmlDetachedResourceRequest
import kotlinxmlsigner.XmlDetachedResourceResolver
import kotlinxmlsigner.XmlSignatureVerification

/** Borrowed data stays fixture-owned until the operation has completed; no hidden retries. */
internal class DetachedResolver(
    private val expectedUri: String,
    private val expectedMaxBytes: Int,
    private val source: suspend () -> ByteArray?,
    private val observed: (XmlDetachedResourceRequest) -> Unit = {},
) : XmlDetachedResourceResolver {
    val calls: AtomicInteger = AtomicInteger()
    val deliveries: AtomicInteger = AtomicInteger()

    override suspend fun resolve(request: XmlDetachedResourceRequest): ByteArray? {
        calls.incrementAndGet()
        check(request.referenceUri == expectedUri)
        check(request.maxBytes == expectedMaxBytes)
        observed(request)
        return source().also { value -> if (value != null) deliveries.incrementAndGet() }
    }
}

internal data class DetachedProbe(
    val result: XmlSignatureVerification,
    val resolver: DetachedResolver,
)
