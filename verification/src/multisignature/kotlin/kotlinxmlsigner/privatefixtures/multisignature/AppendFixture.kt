package kotlinxmlsigner.privatefixtures.multisignature

import java.security.KeyPair
import java.util.concurrent.atomic.AtomicInteger
import kotlinxmlsigner.XmlAppendSameDocumentSignatureOptions
import kotlinxmlsigner.XmlAppendedSameDocumentSignature
import kotlinxmlsigner.XmlPreservedSignatureRequirement
import kotlinxmlsigner.XmlSameDocumentSignatureOptions
import kotlinxmlsigner.XmlSignatureCreation
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureVerification
import kotlinxmlsigner.XmlSignatureVerifier

/** Shared public-API boundary; no library internal symbol is compiled into this caller. */
internal class AppendFixture(
    val platform: AppendPlatform,
    private val asset: (String) -> ByteArray,
    private val record: (AppendRow) -> Unit,
    private val capture: (AppendCapture) -> Unit,
) {
    val worker: AppendWorkerDispatcher = AppendWorkerDispatcher(platform.worker)
    val creator: XmlSignatureCreator = XmlSignatureCreator(workerDispatcher = worker)
    val verifier: XmlSignatureVerifier = XmlSignatureVerifier(workerDispatcher = worker)
    val documents: MutableMap<String, AppendDocument> = linkedMapOf()
    private val creations = AtomicInteger()
    private val verifications = AtomicInteger()

    fun key(role: String): KeyPair = platform.keys(role)

    fun text(name: String): String = asset(name).decodeToString(throwOnInvalidSequence = true)

    fun counts(): AppendCounts =
        AppendCounts(creation = creations.get(), verification = verifications.get())

    suspend fun row(id: String, operation: suspend () -> List<String>): Unit {
        val before = counts()
        val details = operation()
        val observed = counts() - before
        check(observed == AppendPlan.expected(id))
        record(
            AppendRow(
                id = id,
                status = "PASS",
                creationCalls = observed.creation,
                verificationCalls = observed.verification,
                details = details,
            ),
        )
    }

    fun request(
        input: AppendInput = appendInput(),
        recipe: AppendRecipe = appendRecipes().first(),
        targets: List<String> = input.targets,
    ): AppendRequest {
        val pair = key(recipe.role)
        return AppendRequest(
            xml = text("old/${input.assetId}.xml"),
            privateKey = pair.private,
            publicKey = pair.public,
            options =
                XmlSameDocumentSignatureOptions(
                    targets = targets.map(::appendTarget),
                    signatureAlgorithm = recipe.algorithm,
                ),
            preserved =
                XmlPreservedSignatureRequirement(
                    selection = appendSelection(AppendTotals.OLD_SLOT),
                    key = key(input.oldRole).public,
                    requiredPayload = appendRequirement(input.targets.first()),
                ),
        )
    }

    suspend fun append(
        request: AppendRequest,
        selectedCreator: XmlSignatureCreator = creator,
    ): XmlSignatureCreation {
        creations.incrementAndGet()
        return selectedCreator.appendSameDocumentReferences(
            xml = request.xml,
            privateKey = request.privateKey,
            publicKey = request.publicKey,
            options =
                XmlAppendSameDocumentSignatureOptions(
                    newSignature = request.options,
                    preservedSignature = request.preserved,
                ),
            idPolicy = appendIdPolicy(),
        )
    }

    suspend fun ordinaryCreate(request: AppendRequest): XmlSignatureCreation {
        creations.incrementAndGet()
        return creator.createSameDocumentReferences(
            xml = request.xml,
            privateKey = request.privateKey,
            publicKey = request.publicKey,
            options = request.options,
            idPolicy = appendIdPolicy(),
        )
    }

    suspend fun verify(
        request: AppendVerification,
        selectedVerifier: XmlSignatureVerifier = verifier,
    ): XmlSignatureVerification {
        verifications.incrementAndGet()
        return selectedVerifier.verify(
            xml = request.xml,
            key = request.key,
            requiredPayload = request.requirement,
            signatureSelection = request.selection,
            idPolicy = appendIdPolicy(),
        )
    }

    fun document(
        created: XmlAppendedSameDocumentSignature,
        input: AppendInput,
        newSigner: AppendSigner,
    ): AppendDocument {
        appendObservedLocations(created)
        val oldSource = text("old/${input.assetId}.xml")
        appendPreserved(oldSource = oldSource, finalXml = created.xml)
        return AppendDocument(
            xml = created.xml,
            oldSource = oldSource,
            oldSigner =
                AppendSigner(
                    role = input.oldRole,
                    key = key(input.oldRole).public,
                    algorithm = input.algorithm,
                    targets = input.targets,
                    slot = AppendTotals.OLD_SLOT,
                ),
            newSigner = newSigner,
        )
    }

    fun save(id: String, document: AppendDocument, isOpaque: Boolean = false): Unit {
        check(documents.put(id, document) == null)
        capture(AppendCapture(id, document, isOpaque))
    }

    fun notExecutedOpaque(): Unit =
        record(
            AppendRow(
                id = "K01",
                status = "NOT_EXECUTED_PLATFORM_CAPABILITY",
                creationCalls = 0,
                verificationCalls = 0,
                details = emptyList(),
            ),
        )
}
