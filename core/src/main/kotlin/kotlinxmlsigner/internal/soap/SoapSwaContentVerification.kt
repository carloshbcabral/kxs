package kotlinxmlsigner.internal.soap

import java.security.MessageDigest
import java.security.PublicKey
import java.security.cert.X509Certificate
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProtectedPayload
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.signature.JcaSignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureProjectionRequest
import kotlinxmlsigner.internal.signature.SignatureReferenceCheck
import kotlinxmlsigner.internal.signature.SignatureReferenceParser
import kotlinxmlsigner.internal.signature.SignatureReferenceValidator
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureShape
import kotlinxmlsigner.internal.signature.SignatureShapeParser
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureValueVerification
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlSnapshot

/** The MIME receiver owns media admission and supplies stable transfer-decoded bytes. */
internal data class SoapSwaPart(
    val contentId: String,
    val media: SoapAttachmentMedia,
    val bytes: ByteArray,
    val completeHeaders: SoapSwaCompleteHeaders? = null,
)

internal data class SoapSwaRequirements(
    val target: String? = null,
    val isTimestampRequired: Boolean = false,
    val headers: List<XmlExpandedName> = emptyList(),
)

internal data class SoapSwaLimits(val maxInputBytes: Int, val maxDigestBytes: Int) {
    init {
        require(maxInputBytes >= 0 && maxDigestBytes >= 0) {
            "SwA attachment budgets must be non-negative."
        }
    }
}

internal enum class SoapSwaCheck {
    AUTHENTICATED,
    SIGNATURE_MISMATCH,
    XML_REFERENCE_MISMATCH,
    ATTACHMENT_DIGEST_MISMATCH,
}

internal class SoapSwaAttachmentWitness(
    val contentId: String,
    val signatureUri: String,
    val media: SoapAttachmentMedia,
    val transform: SoapSwaTransform,
    private val ownedBytes: ByteArray,
) {
    fun copyBytes(): ByteArray = ownedBytes.copyOf()
}

internal data class SoapSwaAuthenticated(
    val body: XmlProtectedPayload,
    val headers: Map<XmlExpandedName, XmlProtectedPayload>,
    val attachments: List<SoapSwaAttachmentWitness>,
)

private data class SwaEvidence(
    val check: SoapSwaCheck,
    val authenticated: SoapSwaAuthenticated? = null,
)

private class SwaOperation(
    val tree: SignatureTree,
    val plan: SoapSwaPlan,
    val targets: SoapSignatureTargets,
    private val selection: IntArray,
    val parts: List<SoapSwaPart>,
) {
    fun attachmentOrder(): IntArray = selection
}

private val swaIds =
    XmlSignatureIdPolicy(
        registrations = listOf(XmlExpandedName(namespaceUri = WSU, localName = "Id")),
    )

/** All-or-nothing proof. This operation issues no part handle and performs no resource lookup. */
internal class SoapSwaContentVerification(
    private val options: SignatureVerificationOptions,
    private val attachmentLimits: SoapSwaLimits,
    private val dispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    suspend fun verify(
        xml: String,
        key: PublicKey,
        parts: List<SoapSwaPart>,
        requirements: SoapSwaRequirements = SoapSwaRequirements(),
    ): SoapSwaCheck =
        verifyWithCredential(
                xml = xml,
                credential = SoapVerificationCredential.Key(key),
                parts = parts,
                requirements = requirements,
            )
            .check

    suspend fun verifyWithPinnedCertificate(
        xml: String,
        expectedCertificate: X509Certificate,
        parts: List<SoapSwaPart>,
        requirements: SoapSwaRequirements = SoapSwaRequirements(),
    ): SoapSwaCheck =
        verifyWithCredential(
                xml = xml,
                credential = SoapVerificationCredential.Pinned(expectedCertificate),
                parts = parts,
                requirements = requirements,
            )
            .check

    suspend fun authenticatePinnedParts(
        xml: String,
        expectedCertificate: X509Certificate,
        parts: List<SoapSwaPart>,
        requirements: SoapSwaRequirements,
    ): SoapSwaAuthenticated? =
        verifyWithCredential(
                xml = xml,
                credential = SoapVerificationCredential.Pinned(expectedCertificate),
                parts = parts,
                requirements = requirements,
                project = true,
            )
            .authenticated

    private suspend fun verifyWithCredential(
        xml: String,
        credential: SoapVerificationCredential,
        parts: List<SoapSwaPart>,
        requirements: SoapSwaRequirements,
        project: Boolean = false,
    ): SwaEvidence =
        withContext(dispatcher) {
            val context = currentCoroutineContext()
            val checkpoint = { context.ensureActive() }
            val operation =
                setUp(
                    xml = xml,
                    credential = credential,
                    parts = parts,
                    requirements = requirements,
                    checkpoint = checkpoint,
                )
            verifyOperation(operation = operation, checkpoint = checkpoint, project = project)
        }

    private fun setUp(
        xml: String,
        credential: SoapVerificationCredential,
        parts: List<SoapSwaPart>,
        requirements: SoapSwaRequirements,
        checkpoint: () -> Unit,
    ): SwaOperation {
        if (
            parts.size > options.signature.maxReferences ||
                requirements.headers.size >= options.signature.maxReferences
        ) {
            rejectSignature(SignatureRejection.REFERENCE_COUNT_LIMIT)
        }
        val work = XmlSelectionWork(options.reference, checkpoint)
        val ids = SignatureVerificationInputs(options, work).idPolicy(swaIds)
        val snapshot =
            XmlSnapshot.prepare(xml = xml, idPolicy = ids, limits = options.xml, work = work)
        val tree = SignatureTree(snapshot, work)
        val targets =
            SoapSignatureLayout(tree)
                .select(
                    expectedTarget = requirements.target,
                    requiresTimestamp = requirements.isTimestampRequired,
                    requiredHeaders = requirements.headers,
                )
        val plan = plan(tree = tree, targets = targets, credential = credential)
        val indexes =
            SoapAttachmentMembership(
                    maxParts = options.signature.maxReferences,
                    maxIdentifierBytes = options.reference.maxUriUtf8Bytes,
                )
                .match(
                    contentIds = parts.map { it.contentId },
                    referenceUris = plan.attachments.map { it.uri },
                )
        return SwaOperation(
            tree = tree,
            plan = plan,
            targets = targets,
            selection = indexes,
            parts = parts,
        )
    }

    private suspend fun verifyOperation(
        operation: SwaOperation,
        checkpoint: () -> Unit,
        project: Boolean,
    ): SwaEvidence {
        val tree = operation.tree
        val plan = operation.plan
        val crypto = JcaSignatureCrypto(options.rsa, checkpoint)
        val canonical =
            SignatureCanonicalWork(options.signature, options.xml.maxOutputBytes, tree.work)
        if (!SignatureValueVerification(tree, crypto).verify(plan.shape, plan.key, canonical)) {
            return SwaEvidence(SoapSwaCheck.SIGNATURE_MISMATCH)
        }
        val budget =
            if (project) CanonicalProjectionBudget(options.projection, checkpoint) else null
        val result =
            checkXmlReferences(
                tree = tree,
                plan = plan,
                canonical = canonical,
                crypto = crypto,
                budget = budget,
            )
        return if (result == null) {
            SwaEvidence(SoapSwaCheck.XML_REFERENCE_MISMATCH)
        } else {
            verifyAttachments(
                operation = operation,
                result = result,
                crypto = crypto,
                project = project,
            )
        }
    }

    private suspend fun verifyAttachments(
        operation: SwaOperation,
        result: SignatureEngineResult,
        crypto: SignatureCrypto,
        project: Boolean,
    ): SwaEvidence {
        val digest =
            SoapSwaDigestWork(
                limits = attachmentLimits,
                xmlLimits = options.xml,
                maxReferenceBytes = options.signature.maxReferenceBytes,
                dispatcher = dispatcher,
            )
        val matched =
            digest.match(
                references = operation.plan.attachments,
                indexes = operation.attachmentOrder(),
                parts = operation.parts,
                crypto = crypto,
            ) ?: return SwaEvidence(SoapSwaCheck.ATTACHMENT_DIGEST_MISMATCH)
        return if (project) {
            projectEvidence(operation = operation, result = result, attached = matched)
        } else {
            SwaEvidence(SoapSwaCheck.AUTHENTICATED)
        }
    }

    private suspend fun projectEvidence(
        operation: SwaOperation,
        result: SignatureEngineResult,
        attached: List<SoapSwaAttachmentWitness>,
    ): SwaEvidence {
        val admitted =
            SoapPayloadAdmission(
                    snapshot = operation.tree.snapshot,
                    work = operation.tree.work,
                    receipt = options.receipt,
                    dispatcher = dispatcher,
                )
                .admit(
                    SoapSignatureCheck(
                        result = result,
                        authenticated = operation.targets,
                        authenticatedToken = operation.plan.token?.part,
                    ),
                )
        val body = admitted.soap.body
        if (
            body == null ||
                admitted.token == null ||
                admitted.soap.headers.keys != operation.targets.headers.keys
        ) {
            return SwaEvidence(SoapSwaCheck.XML_REFERENCE_MISMATCH)
        }
        return SwaEvidence(
            check = SoapSwaCheck.AUTHENTICATED,
            authenticated =
                SoapSwaAuthenticated(
                    body = body,
                    headers = admitted.soap.headers,
                    attachments = attached,
                ),
        )
    }

    private fun plan(
        tree: SignatureTree,
        targets: SoapSignatureTargets,
        credential: SoapVerificationCredential,
    ): SoapSwaPlan {
        val (key, token) = selectCredential(tree, targets.signature, credential)
        val detached = SoapSwaReferenceParser(tree, options.signature)
        val document = SignatureReferenceParser(tree, options.signature)
        val attachments = ArrayList<SoapSwaReference>()
        val shape =
            SignatureShapeParser(tree, options.signature).parseWithReferences(targets.signature) {
                node,
                _ ->
                val attachment = detached.attachment(node)
                if (attachment == null) {
                    document.parse(node)
                } else {
                    attachments.add(attachment)
                    null
                }
            }
        token?.requireReference(shape)
        val required =
            (listOfNotNull(targets.body, targets.timestamp, token?.part) + targets.headers.values)
                .associateBy {
                    "#${it.id}"
                }
        val actual = shape.references.map { it.uri }
        if (actual.size != required.size || actual.toSet() != required.keys) {
            rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        }
        for (ref in shape.references) {
            if (ref.transforms.singleOrNull()?.algorithm != SignatureAlgorithms.EXCLUSIVE) {
                rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
            }
        }
        return SoapSwaPlan(
            shape = shape,
            key = key,
            token = token,
            required = required,
            attachments = attachments,
        )
    }
}

private data class SoapSwaPlan(
    val shape: SignatureShape,
    val key: PublicKey,
    val token: SoapX509Token?,
    val required: Map<String, SoapPart>,
    val attachments: List<SoapSwaReference>,
)

private fun selectCredential(
    tree: SignatureTree,
    signature: XmlNodeKey,
    credential: SoapVerificationCredential,
): Pair<PublicKey, SoapX509Token?> =
    when (credential) {
        is SoapVerificationCredential.Key -> {
            credential.key to null
        }
        is SoapVerificationCredential.Pinned -> {
            val selected = credential.selectToken(tree, signature)
            selected.verificationKey to selected
        }
    }

private fun checkXmlReferences(
    tree: SignatureTree,
    plan: SoapSwaPlan,
    canonical: SignatureCanonicalWork,
    crypto: SignatureCrypto,
    budget: CanonicalProjectionBudget?,
): SignatureEngineResult? {
    val checked = ArrayList<SignatureReferenceCheck>()
    for ((index, ref) in plan.shape.references.withIndex()) {
        val target = plan.required.getValue(ref.uri).node
        val projection = budget?.let {
            SignatureProjectionRequest(target = target, referenceIndex = index, budget = it)
        }
        val result =
            SignatureReferenceValidator(
                    tree = tree,
                    canonicalWork = canonical,
                    crypto = crypto,
                    projection = projection,
                )
                .check(ref, index)
        if (
            result.state != SignatureCheckState.VALID ||
                result.selection?.snapshot !== tree.snapshot ||
                result.selection.targetKey != target
        ) {
            return null
        }
        checked.add(result)
    }
    val result = SignatureEngineResult(plan.shape, SignatureCheckState.VALID, checked)
    plan.token?.requireCoverage(result)
    return result
}

private class SoapSwaDigestWork(
    limits: SoapSwaLimits,
    private val xmlLimits: XmlLimits,
    private val maxReferenceBytes: Int,
    private val dispatcher: CoroutineDispatcher,
) {
    private var remainingInput = limits.maxInputBytes
    private var remainingDigest = limits.maxDigestBytes

    suspend fun match(
        references: List<SoapSwaReference>,
        indexes: IntArray,
        parts: List<SoapSwaPart>,
        crypto: SignatureCrypto,
    ): List<SoapSwaAttachmentWitness>? {
        val snapshots = indexes.map { index ->
            val part = parts[index]
            if (part.bytes.size > minOf(a = remainingInput, b = xmlLimits.maxInputBytes)) {
                rejectSignature(SignatureRejection.RESOURCE_BYTES_LIMIT)
            }
            remainingInput -= part.bytes.size
            part.copy(bytes = part.bytes.copyOf())
        }
        val witnesses = ArrayList<SoapSwaAttachmentWitness>()
        for (index in references.indices) {
            val part = snapshots[index]
            val reference = references[index]
            val capacity =
                minOf(a = xmlLimits.maxOutputBytes, b = maxReferenceBytes, c = remainingDigest)
            val headers =
                when (reference.transform) {
                    SoapSwaTransform.CONTENT -> byteArrayOf()
                    SoapSwaTransform.COMPLETE ->
                        requireCompleteHeaders(part)
                            .canonicalize(contentId = part.contentId, limit = capacity)
                }
            val bounded =
                SoapAttachmentContent(
                    limits = boundedLimits(capacity - headers.size),
                    dispatcher = dispatcher,
                )
            val canonical = bounded.canonicalize(part.bytes, part.media)
            remainingDigest -= canonical.size + headers.size
            if (!MessageDigest.isEqual(crypto.digest(headers + canonical), reference.digest)) {
                return null
            }
            witnesses.add(
                SoapSwaAttachmentWitness(
                    contentId = part.contentId,
                    signatureUri = reference.uri,
                    media = part.media,
                    transform = reference.transform,
                    ownedBytes = part.bytes,
                ),
            )
        }
        return witnesses
    }

    private fun requireCompleteHeaders(part: SoapSwaPart): SoapSwaCompleteHeaders =
        part.completeHeaders ?: rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)

    private fun boundedLimits(output: Int): XmlLimits =
        XmlLimits(
            maxInputBytes = xmlLimits.maxInputBytes,
            maxOutputBytes = output,
            maxDepth = xmlLimits.maxDepth,
            maxNodes = xmlLimits.maxNodes,
            maxAttributesPerElement = xmlLimits.maxAttributesPerElement,
            maxNamespacesPerElement = xmlLimits.maxNamespacesPerElement,
            maxTextCharacters = xmlLimits.maxTextCharacters,
        )
}
