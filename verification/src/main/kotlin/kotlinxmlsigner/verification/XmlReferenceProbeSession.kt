package kotlinxmlsigner.verification

import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlReferenceUri
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.elementAtPath

internal data class XmlReferenceProbeSession(
    val snapshot: XmlSnapshot,
    val selection: XmlNodeSelection,
    val work: XmlSelectionWork,
)

internal object XmlReferenceProbeSessions {
    fun work(vector: XmlReferenceVector, checkpoint: () -> Unit): XmlSelectionWork =
        XmlSelectionWork(
            limits =
                XmlReferenceLimits(
                    maxUriUtf8Bytes = vector.limits.maxUriUtf8Bytes,
                    maxIdValueUtf8Bytes = vector.limits.maxIdValueUtf8Bytes,
                    maxIdClaims = vector.limits.maxIdClaims,
                ),
            checkpoint = checkpoint,
        )

    fun policy(vector: XmlReferenceVector, work: XmlSelectionWork): XmlIdPolicy =
        XmlIdPolicy(
            registrations = vector.input.registrations,
            isXmlIdProcessing = vector.input.isXmlIdProcessing,
            limits = work.limits,
            checkpoint = work.checkpoint,
        )

    fun prepare(vector: XmlReferenceVector, context: CoroutineContext): XmlReferenceProbeSession {
        val work = work(vector) { context.ensureActive() }
        XmlReferenceProbeChecks.assertParsedNormalization(vector, work)
        val snapshot =
            XmlSnapshot.prepare(
                xml = vector.input.xml,
                idPolicy = policy(vector, work),
                work = work,
            )
        return resolve(vector = vector, snapshot = snapshot, work = work)
    }

    fun resolve(
        vector: XmlReferenceVector,
        snapshot: XmlSnapshot,
        work: XmlSelectionWork,
    ): XmlReferenceProbeSession {
        val sourcePath = vector.operations.sourceUriPath
        val value =
            if (sourcePath == null) {
                vector.input.uri
            } else {
                val element = snapshot.elementAtPath(sourcePath, work.checkpoint)
                val attribute =
                    snapshot.attributeKey(
                        element = element,
                        namespaceUri = vector.operations.sourceUriNamespace,
                        localName = vector.operations.sourceUriLocalName,
                    )
                snapshot.attribute(attribute).value.also { parsedUri ->
                    check(parsedUri == vector.input.uri) {
                        "Parsed reference attribute differs from frozen URI."
                    }
                }
            }
        vector.checks.mappedUri?.let { expected ->
            check(XmlReferenceUri.map(checkNotNull(value), work) == expected) {
                "URI mapping differs from the frozen value."
            }
        }
        val selection =
            XmlReferenceSelection.resolve(
                snapshot = snapshot,
                present = vector.input.isReferencePresent,
                value = value,
                work = work,
            )
        return XmlReferenceProbeSession(snapshot, selection, work)
    }
}
