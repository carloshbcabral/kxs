package kotlinxmlsigner.internal.asic

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNodeKey
import kotlinxmlsigner.internal.xml.XmlOctetInput
import kotlinxmlsigner.internal.xml.XmlText
import kotlinxmlsigner.internal.xml.children

private const val ASIC_NAMESPACE = "http://uri.etsi.org/02918/v1.2.1#"
private const val DS_NAMESPACE = "http://www.w3.org/2000/09/xmldsig#"
private const val ODF_MANIFEST = "META-INF/manifest.xml"

internal data class AsicSignatureDocument(
    val path: String,
    val snapshot: XmlSnapshot,
    val signatureKeys: List<XmlNodeKey>,
    val isAsicWrapper: Boolean,
)

/** Checks the caller-supplied archive name and the inventory relevant to clause 5.3. */
internal fun requireAsicBaselineLayout(archiveName: String, container: AsicPackageSnapshot) {
    if (
        !archiveName.endsWith(container.kind.baselineExtension) ||
            (container.kind == AsicKind.EXTENDED && ODF_MANIFEST !in container.metadataNames())
    ) {
        rejectAsic(AsicPackageRejection.BASELINE_LAYOUT_REQUIRED)
    }
}

/** Structural envelope intake. Signature keys always refer to the original parsed document. */
internal fun readAsicSignatureDocument(
    container: AsicPackageSnapshot,
    path: String,
    baseline: Boolean = false,
    limits: XmlLimits = XmlLimits(),
    checkpoint: () -> Unit = {},
): AsicSignatureDocument {
    if (path !in container.signatureDocumentNames()) {
        rejectAsic(AsicPackageRejection.MISSING_SIGNATURE_DOCUMENT)
    }
    checkpoint()
    if (checkNotNull(container.partSize(path)) > limits.maxInputBytes) {
        throw XmlProcessingException(XmlRejection.INPUT_LIMIT)
    }
    val bytes = checkNotNull(container.copyPart(path))
    val work = XmlSelectionWork(XmlReferenceLimits(), checkpoint)
    val document = XmlOctetInput.read(bytes, limits, checkpoint)
    val snapshot = XmlSnapshot.fromDocument(document, limits = limits, work = work)
    val root = snapshot.element(snapshot.rootKey)
    val isWrapper =
        root.name.namespaceUri == ASIC_NAMESPACE && root.name.localName == "XAdESSignatures"
    val keys =
        when {
            isWrapper -> asicWrapperKeys(snapshot, checkpoint)
            container.kind == AsicKind.SIMPLE -> invalidEnvelope()
            baseline -> rejectAsic(AsicPackageRejection.BASELINE_LAYOUT_REQUIRED)
            root.name.isSignature() -> listOf(snapshot.rootKey)
            else -> rejectAsic(AsicPackageRejection.UNSUPPORTED_SIGNATURE_ENVELOPE)
        }
    return AsicSignatureDocument(
        path = path,
        snapshot = snapshot,
        signatureKeys = keys,
        isAsicWrapper = isWrapper,
    )
}

private val xmlWhitespace = setOf(' ', '\t', '\n', '\r')

private fun asicWrapperKeys(snapshot: XmlSnapshot, checkpoint: () -> Unit): List<XmlNodeKey> {
    if (snapshot.element(snapshot.rootKey).attributes.isNotEmpty()) invalidEnvelope()
    val keys = ArrayList<XmlNodeKey>()
    for (child in snapshot.children(snapshot.rootKey, checkpoint)) {
        when (val node = snapshot.record(child).node) {
            is XmlElement -> {
                if (!node.name.isSignature()) invalidEnvelope()
                keys.add(child)
            }
            is XmlText -> {
                if (node.value.any { it !in xmlWhitespace }) invalidEnvelope()
            }
            is XmlComment,
            is XmlInstruction -> {}
            null -> {
                invalidEnvelope()
            }
        }
    }
    if (keys.isEmpty()) invalidEnvelope()
    return snapshotList(keys)
}

private fun XmlName.isSignature(): Boolean =
    namespaceUri == DS_NAMESPACE && localName == "Signature"

private fun invalidEnvelope(): Nothing = rejectAsic(AsicPackageRejection.INVALID_SIGNATURE_ENVELOPE)
