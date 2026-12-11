package kotlinxmlsigner.internal.odf

import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.internal.odf.OdfPackageRejection as Reason
import kotlinxmlsigner.internal.xml.XmlComment
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlInstruction
import kotlinxmlsigner.internal.xml.XmlNode
import kotlinxmlsigner.internal.xml.XmlOctetInput
import kotlinxmlsigner.internal.xml.XmlText

private const val MANIFEST_NS = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"
private const val SIGNATURE_NS = "urn:oasis:names:tc:opendocument:xmlns:digitalsignature:1.0"
private const val ODF_VERSION = "1.4"
private val supportedMetadata = setOf(ODF_MANIFEST, ODF_DOCUMENT_SIGNATURES)
private val manifestLimits = XmlLimits(maxInputBytes = 524_288, maxDepth = 8, maxNodes = 24_576)
private val signaturesLimits = XmlLimits(maxInputBytes = 1_048_576)

internal fun verifyOdfManifest(
    bytes: ByteArray,
    files: Set<String>,
    mimetype: String?,
    checkpoint: () -> Unit,
) {
    val manifest = metadataRoot(bytes, manifestLimits, checkpoint)
    if (!manifest.matches(namespace = MANIFEST_NS, local = "manifest")) {
        rejectOdf(Reason.INVALID_MANIFEST)
    }
    if (manifest.attribute(namespace = MANIFEST_NS, local = "version") != ODF_VERSION) {
        rejectOdf(Reason.UNSUPPORTED_MANIFEST_VERSION)
    }
    if (files.any { it.startsWith(ODF_METADATA_DIRECTORY) && it !in supportedMetadata }) {
        rejectOdf(Reason.UNSUPPORTED_METADATA_ENTRY)
    }
    val entries = manifestEntries(manifest, checkpoint)
    if (entries["/"] != mimetype) rejectOdf(Reason.MIMETYPE_MISMATCH)
    checkManifestMembership(entries.keys, files)
}

internal fun checkOdfSignatureRoot(bytes: ByteArray, checkpoint: () -> Unit) {
    val signatures = metadataRoot(bytes, signaturesLimits, checkpoint)
    if (!signatures.matches(namespace = SIGNATURE_NS, local = "document-signatures")) {
        rejectOdf(Reason.INVALID_SIGNATURE_CONTAINER)
    }
    if (signatures.attribute(namespace = SIGNATURE_NS, local = "version") != ODF_VERSION) {
        rejectOdf(Reason.UNSUPPORTED_SIGNATURE_VERSION)
    }
}

private fun manifestEntries(manifest: XmlElement, checkpoint: () -> Unit): Map<String, String> =
    buildMap {
        for (entry in metadataChildren(manifest.children)) {
            checkpoint()
            checkUnencryptedFileEntry(entry)
            val path =
                entry.attribute(namespace = MANIFEST_NS, local = "full-path")
                    ?: rejectOdf(Reason.INVALID_MANIFEST)
            val media =
                entry.attribute(namespace = MANIFEST_NS, local = "media-type")
                    ?: rejectOdf(Reason.INVALID_MANIFEST)
            if (path != "/") checkOdfName(path.removeSuffix("/"))
            if (put(key = path, value = media) != null) rejectOdf(Reason.MANIFEST_MEMBERSHIP)
        }
    }

private fun checkUnencryptedFileEntry(entry: XmlElement) {
    if (entry.matches(namespace = MANIFEST_NS, local = "encrypted-key")) {
        rejectOdf(Reason.ENCRYPTION_UNSUPPORTED)
    }
    if (!entry.matches(namespace = MANIFEST_NS, local = "file-entry")) {
        rejectOdf(Reason.INVALID_MANIFEST)
    }
    val children = metadataChildren(entry.children)
    if (children.any { it.matches(namespace = MANIFEST_NS, local = "encryption-data") }) {
        rejectOdf(Reason.ENCRYPTION_UNSUPPORTED)
    }
    if (children.isNotEmpty()) rejectOdf(Reason.INVALID_MANIFEST)
}

private fun checkManifestMembership(entries: Set<String>, files: Set<String>) {
    if (ODF_MIMETYPE in entries || ODF_MANIFEST in entries) rejectOdf(Reason.MANIFEST_MEMBERSHIP)
    val declaredFiles = entries.filterNot { it.endsWith('/') }
    if (declaredFiles.any { it !in files }) rejectOdf(Reason.MANIFEST_MEMBERSHIP)
    if (
        files.any { it != ODF_MIMETYPE && !it.startsWith(ODF_METADATA_DIRECTORY) && it !in entries }
    ) {
        rejectOdf(Reason.MANIFEST_MEMBERSHIP)
    }
    if (entries.any { it != "/" && it.endsWith('/') && it.removeSuffix("/") in files }) {
        rejectOdf(Reason.MANIFEST_MEMBERSHIP)
    }
}

private fun metadataRoot(bytes: ByteArray, limits: XmlLimits, checkpoint: () -> Unit): XmlElement =
    try {
        if (bytes.size > limits.maxInputBytes) rejectOdf(Reason.INVALID_METADATA_XML)
        metadataChildren(XmlOctetInput.read(bytes, limits, checkpoint).children).singleOrNull()
            ?: rejectOdf(Reason.INVALID_METADATA_XML)
    } catch (failure: XmlProcessingException) {
        throw OdfPackageException(Reason.INVALID_METADATA_XML, failure)
    }

private fun metadataChildren(nodes: List<XmlNode>): List<XmlElement> = buildList {
    for (node in nodes) {
        when (node) {
            is XmlElement -> add(node)
            is XmlText ->
                if (node.value.any { it !in " \t\r\n" }) rejectOdf(Reason.INVALID_METADATA_XML)
            is XmlComment,
            is XmlInstruction -> Unit
        }
    }
}

private fun XmlElement.matches(namespace: String, local: String): Boolean =
    name.namespaceUri == namespace && name.localName == local

private fun XmlElement.attribute(namespace: String, local: String): String? =
    attributes
        .singleOrNull { it.name.namespaceUri == namespace && it.name.localName == local }
        ?.value
