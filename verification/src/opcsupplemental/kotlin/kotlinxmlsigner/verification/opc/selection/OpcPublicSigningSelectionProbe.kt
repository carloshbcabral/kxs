package kotlinxmlsigner.verification.opc.selection

import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.time.Instant
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.OpcPackage
import kotlinxmlsigner.OpcPackageSignatureCreation
import kotlinxmlsigner.OpcPackageSignatureCreator
import kotlinxmlsigner.OpcPackageSigningException
import kotlinxmlsigner.OpcPackageSigningOptions
import kotlinxmlsigner.OpcPackageSigningRejection
import kotlinxmlsigner.OpcPackageVerifier
import kotlinxmlsigner.OpcPartCoverage
import kotlinxmlsigner.OpcRelationshipSelection
import kotlinxmlsigner.XmlSignatureCheckState

private const val DOC = "/doc.xml"
private const val NOTE = "/note.xml"
private const val REL = "/_rels/.rels"
private const val PRIMARY = "urn:kxs:synthetic:primary"
private const val SECONDARY = "urn:kxs:synthetic:secondary"
private const val DOCUMENT_ID = "rIdDoc"
private const val RSA_BITS = 2_048
private const val ABOVE_SELECTION_LIMIT = 513
private const val FIXTURE_TIME = 1_780_315_200_000L
private val claimedTime = Instant.parse("2026-01-02T03:04:05Z")

/** Runs the public signing-selection matrix with a synthetic key and package. */
internal fun runSigningSelection(directory: File): Unit = runBlocking {
    check(directory.mkdir())
    val input = fixture(directory)
    val before = input.readBytes()
    val verifier = OpcPackageVerifier()
    val packageValue = verifier.open(input)
    val key = syntheticKey()
    File(directory, "signer.spki.der").writeBytes(key.public.encoded)
    val signer = SigningConsumer(packageValue, key)
    checkAcceptedSelections(directory, verifier, signer)
    checkRejectedSelections(directory, signer)
    check(input.readBytes().contentEquals(before))
    pass("original-input-preserved")
}

private class SigningConsumer(private val source: OpcPackage, private val keys: KeyPair) {
    private val creator = OpcPackageSignatureCreator()

    suspend fun sign(
        directory: File,
        options: OpcPackageSigningOptions,
    ): OpcPackageSignatureCreation =
        creator.create(
            source = source,
            outputDirectory = directory,
            privateKey = keys.private,
            publicKey = keys.public,
            options = options,
        )

    suspend fun verify(verifier: OpcPackageVerifier, file: File): Map<String, OpcPartCoverage> {
        val opened = verifier.open(file)
        val result = opened.verify(opened.signatures().single(), keys.public)
        check(result.integrity == XmlSignatureCheckState.VALID)
        return checkNotNull(result.content).verifiedReferences().associate {
            it.partName to it.coverage
        }
    }
}

private suspend fun checkAcceptedSelections(
    root: File,
    verifier: OpcPackageVerifier,
    signer: SigningConsumer,
) {
    val typeOnly = OpcRelationshipSelection(REL, relationshipTypes = listOf(PRIMARY))
    val first = signer.sign(output(root, "type-only"), options(relationships = listOf(typeOnly)))
    check(
        signer.verify(verifier, first.file) == mapOf(REL to OpcPartCoverage.RELATIONSHIP_SELECTION),
    )
    pass("type-only")

    val ids = mutableListOf(DOCUMENT_ID)
    val types = mutableListOf(SECONDARY)
    val selections =
        mutableListOf(
            OpcRelationshipSelection(
                partName = REL,
                relationshipIds = ids,
                relationshipTypes = types,
            ),
        )
    val parts = mutableListOf(DOC)
    val stable = options(relationships = selections, parts = parts)
    ids[0] = "absent"
    types[0] = "urn:kxs:synthetic:absent"
    selections.clear()
    parts.clear()
    val second = signer.sign(output(root, "copied-selection"), stable)
    check(
        signer.verify(verifier, second.file) ==
            mapOf(DOC to OpcPartCoverage.WHOLE_PART, REL to OpcPartCoverage.RELATIONSHIP_SELECTION),
    )
    pass("combined-selectors-and-owned-options")
}

private fun rejectedOptions(): Map<String, OpcPackageSigningOptions> {
    val byId = OpcRelationshipSelection(REL, relationshipIds = listOf(DOCUMENT_ID))
    return linkedMapOf(
        "empty-manifest" to options(),
        "empty-relationship-selector" to
            options(relationships = listOf(OpcRelationshipSelection(REL))),
        "duplicate-relationship-id" to
            options(
                relationships =
                    listOf(
                        OpcRelationshipSelection(
                            REL,
                            relationshipIds = listOf(DOCUMENT_ID, "RIDDOC"),
                        ),
                    ),
            ),
        "unknown-relationship-id" to
            options(
                relationships =
                    listOf(OpcRelationshipSelection(REL, relationshipIds = listOf("absent"))),
            ),
        "unknown-relationship-type" to
            options(
                relationships =
                    listOf(
                        OpcRelationshipSelection(
                            REL,
                            relationshipTypes = listOf("urn:kxs:synthetic:absent"),
                        ),
                    ),
            ),
        "non-relationship-part" to
            options(
                relationships =
                    listOf(OpcRelationshipSelection(DOC, relationshipIds = listOf(DOCUMENT_ID))),
            ),
        "duplicate-relationship-part" to options(relationships = listOf(byId, byId)),
        "too-many-relationship-selectors" to
            options(
                relationships =
                    listOf(
                        OpcRelationshipSelection(
                            REL,
                            relationshipIds = List(ABOVE_SELECTION_LIMIT) { DOCUMENT_ID },
                        ),
                    ),
            ),
        "too-many-manifest-entries" to options(parts = List(ABOVE_SELECTION_LIMIT) { DOC }),
    )
}

private suspend fun checkRejectedSelections(root: File, signer: SigningConsumer) {
    for ((id, request) in rejectedOptions()) {
        val directory = output(root, id)
        try {
            signer.sign(directory, request)
            error("Unexpected signing acceptance for $id.")
        } catch (failure: OpcPackageSigningException) {
            check(failure.reason == OpcPackageSigningRejection.SIGNING_REJECTED) {
                "Unexpected signing result for $id: " + failure.reason
            }
        }
        check(directory.list().orEmpty().isEmpty())
        pass(id)
    }
}

private fun options(
    parts: List<String> = emptyList(),
    relationships: List<OpcRelationshipSelection> = emptyList(),
): OpcPackageSigningOptions =
    OpcPackageSigningOptions(
        partNames = parts,
        claimedTime = claimedTime,
        relationships = relationships,
    )

private fun fixture(root: File): File {
    val file = File(root, "unsigned.package")
    check(!file.exists())
    val contentTypes =
        """<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>"""
    val relationships =
        """<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rIdDoc" Target="$DOC" Type="$PRIMARY"/><Relationship Id="rIdNote" Target="$NOTE" Type="$SECONDARY"/></Relationships>"""
    val entries =
        mapOf(
            "[Content_Types].xml" to contentTypes,
            REL.removePrefix("/") to relationships,
            DOC.removePrefix("/") to "<doc/>",
            NOTE.removePrefix("/") to "<note/>",
        )
    file.outputStream().use { stream ->
        ZipOutputStream(stream).use { zip ->
            for ((name, content) in entries) {
                zip.putNextEntry(ZipEntry(name).apply { time = FIXTURE_TIME })
                zip.write(content.encodeToByteArray())
                zip.closeEntry()
            }
        }
    }
    return file
}

private fun output(root: File, id: String): File = File(root, id).also { check(it.mkdir()) }

private fun syntheticKey(): KeyPair {
    val random = SecureRandom.getInstance("SHA1PRNG")
    random.setSeed("KotlinXmlSigner test-only OPC selection v1".encodeToByteArray())
    return KeyPairGenerator.getInstance("RSA").run {
        initialize(RSA_BITS, random)
        generateKeyPair()
    }
}

private fun pass(id: String) = System.out.println("PASS opc-public-selection-$id")
