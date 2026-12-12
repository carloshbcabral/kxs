package kotlinxmlsigner.internal.soap

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlProtectedPayload
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.ReferenceDigestMatcher
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCheckState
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
import kotlinxmlsigner.internal.signature.VerificationOperations
import kotlinxmlsigner.internal.signature.rejectSignature
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationInputs
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions

internal data class SoapSwaRequirements(
    val target: String? = null,
    val isTimestampRequired: Boolean = false,
    val headers: List<XmlExpandedName> = emptyList(),
)

internal enum class SoapSwaCheck {
    AUTHENTICATED,
    SIGNATURE_MISMATCH,
    XML_REFERENCE_MISMATCH,
    ATTACHMENT_DIGEST_MISMATCH,
}

internal data class SoapSwaAuthenticated(
    val body: XmlProtectedPayload,
    val headers: Map<XmlExpandedName, XmlProtectedPayload>,
    val attachments: List<SoapSwaAttachmentWitness>,
)

internal data class SwaEvidence(
    val check: SoapSwaCheck,
    val authenticated: SoapSwaAuthenticated? = null,
)

private class SwaOperation<K : Any>(
    val tree: SignatureTree,
    val plan: SoapSwaPlan<K>,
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
internal class SoapSwaVerification<K : Any>(
    private val options: SignatureVerificationOptions,
    private val attachmentLimits: SoapSwaLimits,
    private val dispatcher: CoroutineDispatcher,
    private val createCrypto: (checkpoint: () -> Unit) -> VerificationOperations<K>,
    private val content: SoapSwaContentTransform,
) {
    suspend fun verify(
        xml: String,
        credential: SoapVerificationCredential<K>,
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
        credential: SoapVerificationCredential<K>,
        parts: List<SoapSwaPart>,
        requirements: SoapSwaRequirements,
        checkpoint: () -> Unit,
    ): SwaOperation<K> {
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
        operation: SwaOperation<K>,
        checkpoint: () -> Unit,
        project: Boolean,
    ): SwaEvidence {
        val tree = operation.tree
        val plan = operation.plan
        val crypto = createCrypto(checkpoint)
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
        operation: SwaOperation<K>,
        result: SignatureEngineResult,
        crypto: ReferenceDigestMatcher,
        project: Boolean,
    ): SwaEvidence {
        val digest =
            SoapSwaDigestWork(
                limits = attachmentLimits,
                xmlLimits = options.xml,
                maxReferenceBytes = options.signature.maxReferenceBytes,
                content = content,
                checkpoint = operation.tree.work.checkpoint,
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
        operation: SwaOperation<K>,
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
        credential: SoapVerificationCredential<K>,
    ): SoapSwaPlan<K> {
        val (key, token) = credential.resolve(tree, targets.signature)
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

private data class SoapSwaPlan<K : Any>(
    val shape: SignatureShape,
    val key: K,
    val token: SoapX509Token<K>?,
    val required: Map<String, SoapPart>,
    val attachments: List<SoapSwaReference>,
)

private fun <K : Any> checkXmlReferences(
    tree: SignatureTree,
    plan: SoapSwaPlan<K>,
    canonical: SignatureCanonicalWork,
    crypto: ReferenceDigestMatcher,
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
