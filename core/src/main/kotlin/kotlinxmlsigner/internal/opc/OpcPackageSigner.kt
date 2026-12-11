package kotlinxmlsigner.internal.opc

import java.io.File
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.PublicKey
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinxmlsigner.internal.c14n.CanonicalDocumentWriter
import kotlinxmlsigner.internal.xml.XmlAttribute
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlName
import kotlinxmlsigner.internal.xml.XmlNamespace

// The operation owns this file handle. Generated diagnostics would expose its private path.
@Suppress("detekt.UseDataClass")
internal class OpcWrittenPackage(val file: File, val signatureName: String)

// This request carries operation inputs and borrowed provider handles, with no value semantics.
@Suppress("detekt.UseDataClass")
internal class OpcPackageSigningRequest(
    val signature: OpcSignaturePartRequest,
    val existingKeys: Map<String, PublicKey> = emptyMap(),
    val limits: OpcPackageLimits = OpcPackageLimits(),
)

/** Writes a new archive and verifies all signatures before committing its private staging file. */
internal object OpcPackageSigner {
    private const val ROOT_RELATIONSHIPS = "/_rels/.rels"
    private const val RELATIONSHIPS_NS =
        "http://schemas.openxmlformats.org/package/2006/relationships"
    private const val SIGNATURE_REL = RELATIONSHIPS_NS + "/digital-signature/"
    private const val ORIGIN_TYPE =
        "application/vnd.openxmlformats-package.digital-signature-origin"
    private const val XML_LIMIT = 262_144

    fun write(
        snapshot: OpcPackageSnapshot,
        outputDirectory: File,
        request: OpcPackageSigningRequest,
        checkpoint: () -> Unit = {},
    ): OpcWrittenPackage {
        checkpoint()
        val original = OpcSignatureDiscovery.discover(snapshot, checkpoint)
        require(original.map(OpcPart::name).toSet() == request.existingKeys.keys) {
            "Every existing signature requires its explicit public key."
        }
        for (part in original) {
            OpcSignatureVerifier.verify(
                snapshot = snapshot,
                signaturePart = part,
                key = request.existingKeys.getValue(part.name),
                checkpoint = checkpoint,
            )
        }
        val nonce = UUID.randomUUID().toString()
        val signatureName = "/_xmlsignatures/sig-$nonce.xml"
        require(snapshot.find(signatureName) == null) { "Signature part name already exists." }
        val xml = OpcSignaturePartCreator.create(snapshot, request.signature, checkpoint)
        val updates =
            buildUpdates(
                snapshot = snapshot,
                nonce = nonce,
                signatureName = signatureName,
                signature = xml,
                checkpoint = checkpoint,
            )
        val operationDirectory = Files.createTempDirectory(outputDirectory.toPath(), ".kxs-opc-")
        val temporary = operationDirectory.resolve("archive.tmp").toFile()
        val resultFile = operationDirectory.resolve("signed.package").toFile()
        var isCommitted = false
        try {
            writeArchive(
                snapshot = snapshot,
                updates = updates,
                output = temporary,
                wireBytes = request.limits.wireBytes,
                checkpoint = checkpoint,
            )
            verifyWrittenArchive(
                temporary = temporary,
                request = request,
                signatureName = signatureName,
                checkpoint = checkpoint,
            )
            checkpoint()
            Files.move(temporary.toPath(), resultFile.toPath(), StandardCopyOption.ATOMIC_MOVE)
            isCommitted = true
            return OpcWrittenPackage(resultFile, signatureName)
        } finally {
            if (!isCommitted) {
                temporary.delete()
                operationDirectory.toFile().delete()
            }
        }
    }

    private fun verifyWrittenArchive(
        temporary: File,
        request: OpcPackageSigningRequest,
        signatureName: String,
        checkpoint: () -> Unit,
    ) {
        val result = OpcPackageReader.read(temporary, request.limits, checkpoint)
        val discovered = OpcSignatureDiscovery.discover(result, checkpoint)
        check(discovered.map(OpcPart::name).toSet() == request.existingKeys.keys + signatureName)
        for (candidate in discovered) {
            checkpoint()
            val publicKey =
                if (candidate.name == signatureName) {
                    request.signature.keyPair.public
                } else {
                    request.existingKeys.getValue(candidate.name)
                }
            OpcSignatureVerifier.verify(
                snapshot = result,
                signaturePart = candidate,
                key = publicKey,
                checkpoint = checkpoint,
            )
        }
    }

    private fun buildUpdates(
        snapshot: OpcPackageSnapshot,
        nonce: String,
        signatureName: String,
        signature: ByteArray,
        checkpoint: () -> Unit,
    ): Map<String, ByteArray> {
        val metadata = OpcMetadata.inspect(snapshot, checkpoint)
        val existingOrigin =
            metadata
                .relationships()
                .firstOrNull {
                    it.sourceName == null && it.type == SIGNATURE_REL + "origin"
                }
                ?.target
                ?.name
        val origin = existingOrigin ?: "/_xmlsignatures/origin-$nonce.sigs"
        if (existingOrigin == null) {
            require(snapshot.find(origin) == null) { "Signature origin already exists." }
        }
        val originRelationships =
            origin.substringBeforeLast('/') + "/_rels/" + origin.substringAfterLast('/') + ".rels"
        val existingLinks = snapshot.find(originRelationships)
        if (existingOrigin == null) {
            require(existingLinks == null) { "Origin relationship part already exists." }
        }
        val updates =
            PackageUpdates(
                content = linkedMapOf(signatureName to signature),
                media = linkedMapOf(signatureName to OpcSignatureDiscovery.SIGNATURE_MEDIA),
            )
        if (existingOrigin == null) {
            updates.content[origin] = byteArrayOf()
            updates.media[origin] = ORIGIN_TYPE
            appendLink(
                snapshot = snapshot,
                updates = updates,
                link =
                    RelationshipLink(
                        partName = ROOT_RELATIONSHIPS,
                        kind = "origin",
                        target = origin,
                    ),
                nonce = nonce,
                checkpoint = checkpoint,
            )
        }
        appendLink(
            snapshot = snapshot,
            updates = updates,
            link =
                RelationshipLink(
                    partName = existingLinks?.name ?: originRelationships,
                    kind = "signature",
                    target = signatureName,
                ),
            nonce = nonce,
            checkpoint = checkpoint,
        )
        appendMediaTypes(snapshot, updates, checkpoint)
        return updates.content
    }

    private fun appendMediaTypes(
        snapshot: OpcPackageSnapshot,
        updates: PackageUpdates,
        checkpoint: () -> Unit,
    ) {
        val document = OpcMetadata.readDocument(snapshot.copyMediaTypes(), checkpoint)
        val root = document.children.filterIsInstance<XmlElement>().single()
        val overrides =
            updates.media.map { (name, value) ->
                checkpoint()
                child(root, "Override", "PartName" to name, "ContentType" to value)
            }
        updates.content["/[Content_Types].xml"] =
            append(document = document, root = root, children = overrides, checkpoint = checkpoint)
    }

    private data class PackageUpdates(
        val content: MutableMap<String, ByteArray>,
        val media: MutableMap<String, String>,
    )

    private data class RelationshipLink(val partName: String, val kind: String, val target: String)

    private fun appendLink(
        snapshot: OpcPackageSnapshot,
        updates: PackageUpdates,
        link: RelationshipLink,
        nonce: String,
        checkpoint: () -> Unit,
    ) {
        val old = snapshot.find(link.partName)
        val document =
            if (old != null) {
                OpcMetadata.readDocument(old.copyContent(), checkpoint)
            } else {
                updates.media[link.partName] = OPC_RELATIONSHIPS_MEDIA_TYPE
                XmlDocument(
                    listOf(
                        XmlElement(
                            name =
                                XmlName(
                                    namespaceUri = RELATIONSHIPS_NS,
                                    localName = "Relationships",
                                    prefix = "",
                                ),
                            namespaces = listOf(XmlNamespace(prefix = "", uri = RELATIONSHIPS_NS)),
                            attributes = emptyList(),
                            children = emptyList(),
                        ),
                    ),
                )
            }
        val root = document.children.filterIsInstance<XmlElement>().single()
        val relationship =
            child(
                root,
                "Relationship",
                "Id" to "kxs-$nonce",
                "Type" to (SIGNATURE_REL + link.kind),
                "Target" to link.target,
            )
        updates.content[old?.name ?: link.partName] =
            append(
                document = document,
                root = root,
                children = listOf(relationship),
                checkpoint = checkpoint,
            )
    }

    private fun child(
        parent: XmlElement,
        name: String,
        vararg attributes: Pair<String, String>,
    ): XmlElement =
        XmlElement(
            name =
                XmlName(
                    namespaceUri = parent.name.namespaceUri,
                    localName = name,
                    prefix = parent.name.prefix,
                ),
            namespaces = emptyList(),
            attributes =
                attributes.map { (key, value) ->
                    XmlAttribute(XmlName(namespaceUri = "", localName = key, prefix = ""), value)
                },
            children = emptyList(),
        )

    private fun append(
        document: XmlDocument,
        root: XmlElement,
        children: List<XmlElement>,
        checkpoint: () -> Unit,
    ): ByteArray =
        CanonicalDocumentWriter.write(
            document =
                XmlDocument(
                    document.children.map { node ->
                        if (node === root) root.copy(children = root.children + children) else node
                    },
                ),
            includeComments = true,
            maxOutputBytes = XML_LIMIT,
            checkpoint = checkpoint,
        )

    private fun writeArchive(
        snapshot: OpcPackageSnapshot,
        updates: Map<String, ByteArray>,
        output: File,
        wireBytes: Long,
        checkpoint: () -> Unit,
    ) {
        output.outputStream().use { stream ->
            ZipOutputStream(WireBoundedOutput(stream, wireBytes)).use { zip ->
                for (part in snapshot.parts()) {
                    if (part.name !in updates) {
                        writeEntry(
                            zip = zip,
                            name = part.name,
                            bytes = part.copyContent(),
                            checkpoint = checkpoint,
                        )
                    }
                }
                for ((name, content) in updates) {
                    writeEntry(zip = zip, name = name, bytes = content, checkpoint = checkpoint)
                }
            }
        }
    }

    private fun writeEntry(
        zip: ZipOutputStream,
        name: String,
        bytes: ByteArray,
        checkpoint: () -> Unit,
    ) {
        checkpoint()
        zip.putNextEntry(ZipEntry(name.removePrefix("/")))
        var offset = 0
        while (offset < bytes.size) {
            checkpoint()
            val count = minOf(a = 16_384, b = bytes.size - offset)
            zip.write(bytes, offset, count)
            offset += count
        }
        zip.closeEntry()
    }
}

/** The owner closes the underlying file, even when ZIP creation fails before closing. */
private class WireBoundedOutput(private val output: OutputStream, maximumBytes: Long) :
    OutputStream() {
    private var remaining = maximumBytes

    override fun write(value: Int) {
        requireCapacity(1)
        output.write(value)
        remaining--
    }

    override fun write(buffer: ByteArray, offset: Int, length: Int) {
        requireCapacity(length)
        output.write(buffer, offset, length)
        remaining -= length
    }

    private fun requireCapacity(length: Int) {
        if (length > remaining) throw OpcPackageException(OpcPackageRejection.PACKAGE_LIMIT)
    }
}
