package kotlinxmlsigner.verification

import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.CanonicalXmlVersion
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.internal.c14n.CanonicalSelectionOptions
import kotlinxmlsigner.internal.c14n.CanonicalSelectionWriter
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.transform.EnvelopedSignatureTransform
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.elementAtPath

private const val SELECTION_URI_LIMIT: Int = 256
private const val SELECTION_ID_VALUE_LIMIT: Int = 64
private const val SELECTION_ID_CLAIM_LIMIT: Int = 16

/** One real owned operation and its source identity, with no reconstructed canonical input. */
internal class XmlSelectionProbeSession(
    val vector: XmlSelectionVector,
    val work: XmlSelectionWork,
    val snapshot: XmlSnapshot,
    val registrations: MutableList<XmlIdRegistration>,
    val policy: XmlIdPolicy,
) {
    val observations: MutableList<String> = ArrayList()
    val initialIdClaims: Int = snapshot.idClaimCount
    val initial: XmlNodeSelection =
        XmlSelectionProbeAtoms.select(
            input = vector.input.selection,
            snapshot = snapshot,
            work = work,
        )
    var selected: XmlNodeSelection = initial
        private set

    fun transform(foreign: Boolean = false): Unit {
        val transform = vector.input.transform ?: return
        check(transform.algorithm == "http://www.w3.org/2000/09/xmldsig#enveloped-signature")
        check(transform.isDerivingNearestSignature)
        val source =
            if (foreign) {
                create(vector = vector, checkpoint = work.checkpoint).snapshot
            } else {
                snapshot
            }
        val key =
            source.elementAtPath(
                path = checkNotNull(transform.transformElementPath),
                checkpoint = work.checkpoint,
            )
        if (foreign) check(source.documentKey != snapshot.documentKey)
        selected =
            EnvelopedSignatureTransform.apply(input = selected, transformElement = key, work = work)
        observations.add("transformApplied")
    }

    fun requireLocation(): Unit {
        val location = vector.assertions.expectedLocation ?: return
        selected.requireLocation(
            expected =
                snapshot.elementAtPath(
                    path = location.expectedElementPath,
                    checkpoint = work.checkpoint,
                ),
            expectedParent =
                snapshot.elementAtPath(
                    path = location.requiredParentPath,
                    checkpoint = work.checkpoint,
                ),
        )
        observations.add("locationChecked")
    }

    fun replaceSelection(value: XmlNodeSelection): Unit {
        check(value.snapshot === snapshot)
        selected = value
    }

    fun write(): ByteArray {
        val canonicalization = vector.input.canonicalization
        val prefixes =
            if (canonicalization.algorithm == "EXCLUSIVE_1_0") {
                canonicalization.inclusiveNamespacePrefixes.toSet()
            } else {
                null
            }
        val version =
            when (canonicalization.algorithm) {
                "INCLUSIVE_1_0",
                "EXCLUSIVE_1_0" -> CanonicalXmlVersion.XML_1_0
                "INCLUSIVE_1_1" -> CanonicalXmlVersion.XML_1_1
                else -> error("The fixture canonicalization algorithm is unknown.")
            }
        return CanonicalSelectionWriter.write(
            selection = selected,
            options =
                CanonicalSelectionOptions(
                    inclusiveVersion = version,
                    isIncludingComments = canonicalization.isIncludingComments,
                    inclusiveNamespacePrefixes = prefixes,
                    maxOutputBytes =
                        vector.input.limits.maxOutputBytes ?: XmlLimits().maxOutputBytes,
                ),
            work = work,
        )
    }

    companion object {
        fun create(vector: XmlSelectionVector, checkpoint: () -> Unit): XmlSelectionProbeSession {
            val limits =
                XmlReferenceLimits(
                    maxUriUtf8Bytes = SELECTION_URI_LIMIT,
                    maxIdValueUtf8Bytes = SELECTION_ID_VALUE_LIMIT,
                    maxIdClaims =
                        vector.input.referenceLimits.maxIdClaims ?: SELECTION_ID_CLAIM_LIMIT,
                )
            val work = XmlSelectionWork(limits = limits, checkpoint = checkpoint)
            val registrations =
                mutableListOf(XmlIdRegistration(namespaceUri = "", localName = "Id"))
            val policy =
                XmlIdPolicy(registrations = registrations, limits = limits, checkpoint = checkpoint)
            val snapshot =
                XmlSnapshot.prepare(
                    xml = vector.input.xml,
                    idPolicy = policy,
                    limits =
                        XmlLimits(
                            maxNodes = vector.input.limits.maxNodes ?: XmlLimits().maxNodes,
                            maxOutputBytes =
                                vector.input.limits.maxOutputBytes ?: XmlLimits().maxOutputBytes,
                        ),
                    work = work,
                )
            return XmlSelectionProbeSession(
                vector = vector,
                work = work,
                snapshot = snapshot,
                registrations = registrations,
                policy = policy,
            )
        }

        fun create(
            vector: XmlSelectionVector,
            context: CoroutineContext,
        ): XmlSelectionProbeSession =
            create(vector = vector, checkpoint = { context.ensureActive() })
    }
}
