package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.XmlSignatureManifestRejection
import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.reference.XmlReferenceForm
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal data class SignatureManifestReferenceCheck(
    val path: List<Int>,
    val uri: String,
    val state: SignatureCheckState,
    val failure: SignatureFailure?,
)

internal data class SignatureManifestStop(
    val path: List<Int>,
    val failure: SignatureFailure? = null,
    val rejection: XmlSignatureManifestRejection? = null,
)

internal class SignatureManifestResult(
    val state: SignatureCheckState,
    directIndexes: List<Int>,
    references: List<SignatureManifestReferenceCheck>,
    val stop: SignatureManifestStop? = null,
) {
    val directIndexes: List<Int> = snapshotList(directIndexes)
    val references: List<SignatureManifestReferenceCheck> = snapshotList(references)
}

/** Walks only authenticated Manifest declarations in the selected signature's own Objects. */
internal class SignatureManifestVerification(
    private val tree: SignatureTree,
    operationLimits: SignatureOperationLimits,
    private val manifestLimits: XmlSignatureManifestLimits,
    private val validator: SignatureReferenceValidator,
    private val areExtendedTransformsAllowed: Boolean,
) {
    private val parser = SignatureReferenceParser(tree, operationLimits)
    private val results = ArrayList<SignatureManifestReferenceCheck>()
    private val active = HashSet<XmlNodeKey>()
    private val directIndexes = ArrayList<Int>()
    private var stop: SignatureManifestStop? = null

    fun verify(result: SignatureEngineResult): SignatureManifestResult {
        val state =
            if (result.integrityState == SignatureCheckState.VALID) {
                verifyRoots(result)
            } else {
                SignatureCheckState.NOT_EVALUATED
            }
        return SignatureManifestResult(
            state = state,
            directIndexes = directIndexes,
            references = results,
            stop = stop,
        )
    }

    private fun verifyRoots(result: SignatureEngineResult): SignatureCheckState {
        for ((index, check) in result.references.withIndex()) {
            tree.work.checkpoint()
            val path = listOf(index)
            val state =
                verifyPath(path) {
                    val manifestEdge = edge(check.reference)
                    if (manifestEdge == null) {
                        SignatureCheckState.VALID
                    } else {
                        directIndexes.add(index)
                        descend(
                            check = check,
                            edge = manifestEdge,
                            signature = result.shape.signature,
                            path = path,
                        )
                    }
                }
            if (state != SignatureCheckState.VALID) return state
        }
        return SignatureCheckState.VALID
    }

    private fun descend(
        check: SignatureReferenceCheck,
        edge: ManifestEdge,
        signature: XmlNodeKey,
        path: List<Int>,
    ): SignatureCheckState {
        tree.work.checkpoint()
        val target = requireTarget(check, edge, signature)
        if (path.size > manifestLimits.maxDepth) reject(XmlSignatureManifestRejection.DEPTH_LIMIT)
        if (!active.add(target)) reject(XmlSignatureManifestRejection.CYCLE)
        return try {
            verifyChildren(target, signature, path)
        } finally {
            active.remove(target)
        }
    }

    private fun requireTarget(
        check: SignatureReferenceCheck,
        edge: ManifestEdge,
        signature: XmlNodeKey,
    ): XmlNodeKey {
        val target = edge.target ?: reject(XmlSignatureManifestRejection.TARGET)
        val selection = check.selection ?: reject(XmlSignatureManifestRejection.TRANSFORM)
        if (
            selection.snapshot !== tree.snapshot ||
                selection.targetKey != target ||
                !isWholeDeclaration(check)
        ) {
            reject(XmlSignatureManifestRejection.TRANSFORM)
        }
        val parent = tree.snapshot.record(target).parent
        if (
            parent == null ||
                !tree.isElement(parent, "Object") ||
                tree.snapshot.record(parent).parent != signature
        ) {
            reject(XmlSignatureManifestRejection.TARGET)
        }
        return target
    }

    private fun verifyChildren(
        target: XmlNodeKey,
        signature: XmlNodeKey,
        path: List<Int>,
    ): SignatureCheckState {
        tree.attributes(target, setOf("Id"))
        val children = tree.elements(target)
        if (children.isEmpty()) reject(XmlSignatureManifestRejection.EMPTY)
        for ((index, key) in children.withIndex()) {
            val childPath = snapshotList(path + index)
            val state =
                verifyPath(childPath) {
                    if (results.size >= manifestLimits.maxReferences) {
                        reject(XmlSignatureManifestRejection.REFERENCE_COUNT_LIMIT)
                    }
                    tree.work.selectionVisit()
                    checkChild(key, childPath, signature)
                }
            if (state != SignatureCheckState.VALID) return state
        }
        return SignatureCheckState.VALID
    }

    private fun checkChild(
        key: XmlNodeKey,
        path: List<Int>,
        signature: XmlNodeKey,
    ): SignatureCheckState {
        val reference = parser.parse(key, areExtendedTransformsAllowed, allowManifest = true)
        val check = validator.check(reference)
        results.add(
            SignatureManifestReferenceCheck(
                path = path,
                uri = reference.uri,
                state = check.state,
                failure = check.failure,
            ),
        )
        val edge = if (check.state == SignatureCheckState.VALID) edge(reference) else null
        return if (edge == null) {
            check.state
        } else {
            descend(check = check, edge = edge, signature = signature, path = path)
        }
    }

    private fun edge(reference: SignatureReference): ManifestEdge? {
        tree.work.selectionVisit()
        val target = reference.parsed.targetId?.let(tree.snapshot::findId)
        return when {
            target != null && tree.isElement(target, "Manifest") -> ManifestEdge(target)
            reference.type == SignatureAlgorithms.MANIFEST -> ManifestEdge(null)
            else -> null
        }
    }

    private fun isWholeDeclaration(check: SignatureReferenceCheck): Boolean {
        val form = check.reference.parsed.form
        val isIdReference =
            form == XmlReferenceForm.SHORTHAND || form == XmlReferenceForm.XPOINTER_ID
        val transforms = check.reference.transforms
        if (transforms.isEmpty()) return isIdReference
        val method = transforms.singleOrNull()?.canonicalization
        return isIdReference && method != null && method.inclusivePrefixes == null
    }

    private inline fun verifyPath(
        path: List<Int>,
        verify: () -> SignatureCheckState,
    ): SignatureCheckState =
        try {
            verify()
        } catch (failure: ManifestTraversalException) {
            stop = SignatureManifestStop(path, rejection = failure.reason)
            SignatureCheckState.NOT_EVALUATED
        } catch (failure: SignatureOperationException) {
            failed(path, SignatureFailure.Shape(failure.reason))
        } catch (failure: XmlReferenceException) {
            failed(path, SignatureFailure.Reference(failure.reason))
        } catch (failure: XmlProcessingException) {
            failed(path, SignatureFailure.Xml(failure.reason))
        }

    private fun reject(reason: XmlSignatureManifestRejection): Nothing =
        throw ManifestTraversalException(reason)

    private fun failed(path: List<Int>, failure: SignatureFailure): SignatureCheckState {
        stop = SignatureManifestStop(path, failure = failure)
        return SignatureCheckState.NOT_EVALUATED
    }

    private data class ManifestEdge(val target: XmlNodeKey?)

    private class ManifestTraversalException(val reason: XmlSignatureManifestRejection) :
        IllegalArgumentException(reason.name)
}
