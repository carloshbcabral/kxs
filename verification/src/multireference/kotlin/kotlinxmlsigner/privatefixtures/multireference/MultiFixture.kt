package kotlinxmlsigner.privatefixtures.multireference

import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.XmlCreatedSameDocumentSignature
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSameDocumentSignatureOptions
import kotlinxmlsigner.XmlSignatureCreation
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureVerification
import kotlinxmlsigner.XmlSignatureVerifier

/**
 * Exact public-call accounting is shared; native internal signing/replay is not counted as calls.
 */
internal class MultiFixture(
    val keys: (String) -> KeyPair,
    private val asset: (String) -> ByteArray,
    val main: MultiMainAdapter,
    workerDispatcher: CoroutineDispatcher,
    private val record: (MultiRow) -> Unit,
    private val capture: (MultiCapture) -> Unit,
) {
    val worker: MultiWorkerDispatcher = MultiWorkerDispatcher(workerDispatcher)
    val creator: XmlSignatureCreator = XmlSignatureCreator(workerDispatcher = worker)
    val verifier: XmlSignatureVerifier = XmlSignatureVerifier(workerDispatcher = worker)
    val originals: MutableMap<String, MultiOriginal> = linkedMapOf()
    private val creationCalls = AtomicInteger()
    private val verificationCalls = AtomicInteger()
    private val constructorChecks = AtomicInteger()

    fun text(name: String): String = asset(name).decodeToString(throwOnInvalidSequence = true)

    fun counts(): MultiCounts =
        MultiCounts(
            creation = creationCalls.get(),
            verification = verificationCalls.get(),
            constructors = constructorChecks.get(),
        )

    suspend fun row(id: String, operation: suspend () -> List<String>): Unit {
        val before = counts()
        val details = operation()
        val observed = counts() - before
        check(observed == MultiPlan.expected(id))
        record(
            MultiRow(
                id = id,
                status = "PASS",
                creationCalls = observed.creation,
                verificationCalls = observed.verification,
                constructorChecks = observed.constructors,
                details = details,
            ),
        )
    }

    suspend fun create(
        xml: String,
        options: XmlSameDocumentSignatureOptions,
        pair: KeyPair = keys(MULTI_RSA),
        configuration: MultiCreationConfiguration = MultiCreationConfiguration(),
        privateKey: PrivateKey = pair.private,
    ): XmlSignatureCreation {
        creationCalls.incrementAndGet()
        return (configuration.creator ?: creator).createSameDocumentReferences(
            xml = xml,
            privateKey = privateKey,
            publicKey = pair.public,
            options = options,
            idPolicy = configuration.policy,
        )
    }

    suspend fun verify(
        xml: String,
        key: PublicKey,
        requirement: XmlPayloadRequirement,
        selectedVerifier: XmlSignatureVerifier = verifier,
    ): XmlSignatureVerification {
        verificationCalls.incrementAndGet()
        return selectedVerifier.verify(
            xml = xml,
            key = key,
            requiredPayload = requirement,
            idPolicy = multiIdPolicy(),
        )
    }

    fun assertConstructorRejected(operation: () -> Unit): Unit {
        constructorChecks.incrementAndGet()
        var isRejected = false
        try {
            operation()
        } catch (_: IllegalArgumentException) {
            isRejected = true
        }
        check(isRejected)
    }

    fun save(
        id: String,
        created: XmlCreatedSameDocumentSignature,
        pair: KeyPair,
        targets: List<String>,
        isOpaque: Boolean = false,
    ): Unit {
        val original =
            MultiOriginal(
                xml = created.xml,
                pair = pair,
                options = created.options,
                targets = targets.toList(),
            )
        check(originals.put(id, original) == null)
        capture(
            MultiCapture(
                id = id,
                xml = created.xml,
                publicKey = pair.public,
                algorithm = created.options.signatureAlgorithm,
                targets = targets.map { MultiCaptureTarget(it, multiLocation(it)) },
                isOpaque = isOpaque,
            ),
        )
    }

    fun notExecutedOpaque(): Unit =
        record(
            MultiRow(
                id = "K01",
                status = "NOT_EXECUTED_PLATFORM_CAPABILITY",
                creationCalls = 0,
                verificationCalls = 0,
                constructorChecks = 0,
                details = emptyList(),
            ),
        )
}
