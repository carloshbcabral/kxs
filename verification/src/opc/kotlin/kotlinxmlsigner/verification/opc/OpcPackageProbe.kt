package kotlinxmlsigner.verification.opc

import java.io.File
import java.security.KeyPair
import java.time.Instant
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinxmlsigner.OpcPackage
import kotlinxmlsigner.OpcPackageLimits
import kotlinxmlsigner.OpcPackageOpenException
import kotlinxmlsigner.OpcPackageOpenRejection
import kotlinxmlsigner.OpcPackageSignatureCreation
import kotlinxmlsigner.OpcPackageSignatureCreator
import kotlinxmlsigner.OpcPackageSigningException
import kotlinxmlsigner.OpcPackageSigningOptions
import kotlinxmlsigner.OpcPackageSigningRejection
import kotlinxmlsigner.OpcPackageVerifier
import kotlinxmlsigner.OpcPartCoverage
import kotlinxmlsigner.OpcRelationshipSelection
import kotlinxmlsigner.OpcVerificationRejection
import kotlinxmlsigner.XmlSignatureAssessmentState
import kotlinxmlsigner.XmlSignatureCheckState

private const val FIRST_OUTPUT = "first"
private const val DOCUMENT = "/doc.xml"
private const val RELATIONSHIPS = "/_rels/.rels"
private const val NOTE = "/note.xml"
private val claimedTime = Instant.parse("2026-06-01T12:00:00Z")

internal object OpcPackageProbe {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        check(arguments.size == 1)
        val work = File(arguments.single())
        check(work.mkdir()) { "Select a new owned OPC work directory." }
        val unsigned = File(work, "unsigned.package")
        writeUnsignedOpcFixture(unsigned)
        val original = unsigned.readBytes()
        val verifier = OpcPackageVerifier()
        val source = verifier.open(unsigned)
        check(source.signatures().isEmpty())
        check(source.partNames().containsAll(listOf(DOCUMENT, RELATIONSHIPS, NOTE)))
        pass("OPC001")

        val firstKey = opcTestKey("signer")
        val secondKey = opcTestKey("second")
        writeOpcPublicKeys(directory = work, first = firstKey.public, second = secondKey.public)
        val creator = OpcPackageSignatureCreator()
        val signed = signInitial(creator = creator, source = source, keys = firstKey, work = work)
        check(unsigned.readBytes().contentEquals(original))
        check(signed.file.parentFile?.parentFile == File(work, FIRST_OUTPUT))
        pass("OPC002")

        val signedPackage = verifier.open(signed.file)
        checkVerifiedScopes(signedPackage, signed, firstKey)
        checkCandidateRejections(
            verifier = verifier,
            opened = signedPackage,
            signed = signed,
            wrong = secondKey,
        )
        checkPreservation(signed = signed, first = firstKey, second = secondKey, work = work)
        checkSigningRejections(
            creator = creator,
            source = source,
            signed = signedPackage,
            key = secondKey,
            work = work,
        )
        checkArchiveBudget(unsigned)
        val cancelled =
            launch(start = CoroutineStart.UNDISPATCHED) {
                currentCoroutineContext().cancel()
                verifier.open(unsigned)
                error("The cancelled OPC open returned normally.")
            }
        cancelled.join()
        check(cancelled.isCancelled)
        pass("OPC013")
    }
}

private suspend fun signInitial(
    creator: OpcPackageSignatureCreator,
    source: OpcPackage,
    keys: KeyPair,
    work: File,
): OpcPackageSignatureCreation =
    creator.create(
        source = source,
        outputDirectory = ownedChild(work, FIRST_OUTPUT),
        privateKey = keys.private,
        publicKey = keys.public,
        options =
            OpcPackageSigningOptions(
                partNames = listOf(DOCUMENT),
                claimedTime = claimedTime,
                relationships =
                    listOf(
                        OpcRelationshipSelection(RELATIONSHIPS, relationshipIds = listOf("rId1")),
                    ),
            ),
    )

private suspend fun checkVerifiedScopes(
    opened: OpcPackage,
    signed: OpcPackageSignatureCreation,
    keys: KeyPair,
) {
    val candidate = opened.signatures().single()
    check(candidate.partName == signed.signaturePartName)
    val result = opened.verify(candidate, keys.public)
    check(result.integrity == XmlSignatureCheckState.VALID && result.rejection == null)
    check(result.assessments.signerTrust == XmlSignatureAssessmentState.NOT_ASSESSED)
    val receipt = checkNotNull(result.content)
    check(receipt.copySignerCertificateDer() == null)
    val bytes = checkNotNull(receipt.copyWholePart(DOCUMENT))
    check(bytes.decodeToString() == PAYLOAD)
    bytes.fill(0)
    check(receipt.copyWholePart(DOCUMENT)?.decodeToString() == PAYLOAD)
    pass("OPC003")

    val references = receipt.verifiedReferences().associate { it.partName to it.coverage }
    check(references[DOCUMENT] == OpcPartCoverage.WHOLE_PART)
    check(references[RELATIONSHIPS] == OpcPartCoverage.RELATIONSHIP_SELECTION)
    check(receipt.copyWholePart(RELATIONSHIPS) == null)
    check(NOTE in receipt.unreferencedParts() && receipt.copyWholePart(NOTE) == null)
    pass("OPC004")
}

private suspend fun checkCandidateRejections(
    verifier: OpcPackageVerifier,
    opened: OpcPackage,
    signed: OpcPackageSignatureCreation,
    wrong: KeyPair,
) {
    val candidate = opened.signatures().single()
    val foreign = verifier.open(signed.file).verify(candidate, wrong.public)
    check(
        foreign.rejection == OpcVerificationRejection.FOREIGN_CANDIDATE && foreign.content == null,
    )
    pass("OPC005")

    val wrongKey = opened.verify(candidate, wrong.public)
    check(wrongKey.integrity == XmlSignatureCheckState.INVALID && wrongKey.content == null)
    check(wrongKey.rejection == OpcVerificationRejection.SIGNATURE_INTEGRITY_MISMATCH)
    pass("OPC006")

    val noCertificate = opened.verifyEmbeddedCertificate(candidate)
    check(noCertificate.rejection == OpcVerificationRejection.MISSING_EMBEDDED_CERTIFICATE)
    check(noCertificate.content == null)
    pass("OPC007")
}

private suspend fun checkPreservation(
    signed: OpcPackageSignatureCreation,
    first: KeyPair,
    second: KeyPair,
    work: File,
) {
    val verifier = OpcPackageVerifier()
    val appended =
        OpcPackageSignatureCreator()
            .create(
                source = verifier.open(signed.file),
                outputDirectory = ownedChild(work, "append"),
                privateKey = second.private,
                publicKey = second.public,
                options =
                    OpcPackageSigningOptions(
                        partNames = listOf(NOTE),
                        claimedTime = claimedTime,
                        existingSignatureKeys = mapOf(signed.signaturePartName to first.public),
                    ),
            )
    val both = verifier.open(appended.file)
    val candidates = both.signatures().associateBy { it.partName }
    check(candidates.keys == setOf(signed.signaturePartName, appended.signaturePartName))
    val firstResult = both.verify(candidates.getValue(signed.signaturePartName), first.public)
    val secondResult = both.verify(candidates.getValue(appended.signaturePartName), second.public)
    check(firstResult.integrity == XmlSignatureCheckState.VALID)
    check(secondResult.integrity == XmlSignatureCheckState.VALID)
    check(
        entryBytes(signed.file, signed.signaturePartName)
            .contentEquals(entryBytes(appended.file, signed.signaturePartName)),
    )
    pass("OPC008")
}

private suspend fun checkSigningRejections(
    creator: OpcPackageSignatureCreator,
    source: OpcPackage,
    signed: OpcPackage,
    key: KeyPair,
    work: File,
) {
    val rejected = ownedChild(work, "rejected")
    expectSigningRejection(OpcPackageSigningRejection.PRESERVATION_KEYS) {
        creator.create(
            source = signed,
            outputDirectory = rejected,
            privateKey = key.private,
            publicKey = key.public,
            options = OpcPackageSigningOptions(listOf(DOCUMENT), claimedTime),
        )
    }
    pass("OPC009")
    expectSigningRejection(OpcPackageSigningRejection.PART_SELECTION) {
        creator.create(
            source = source,
            outputDirectory = rejected,
            privateKey = key.private,
            publicKey = key.public,
            options = OpcPackageSigningOptions(listOf("/DOC.XML"), claimedTime),
        )
    }
    pass("OPC010")
    expectSigningRejection(OpcPackageSigningRejection.SIGNING_REJECTED) {
        OpcPackageSignatureCreator(OpcPackageLimits(maxArchiveBytes = 1))
            .create(
                source = source,
                outputDirectory = rejected,
                privateKey = key.private,
                publicKey = key.public,
                options = OpcPackageSigningOptions(listOf(DOCUMENT), claimedTime),
            )
    }
    check(checkNotNull(rejected.listFiles()).isEmpty())
    pass("OPC011")
}

private suspend fun expectSigningRejection(
    reason: OpcPackageSigningRejection,
    operation: suspend () -> Unit,
) {
    try {
        operation()
        error("The rejected OPC signing operation returned normally.")
    } catch (failure: OpcPackageSigningException) {
        check(failure.reason == reason)
    }
}

private suspend fun checkArchiveBudget(unsigned: File) {
    try {
        OpcPackageVerifier(OpcPackageLimits(maxArchiveBytes = 1)).open(unsigned)
        error("The OPC verifier admitted a file above its archive budget.")
    } catch (failure: OpcPackageOpenException) {
        check(failure.reason == OpcPackageOpenRejection.RESOURCE_LIMIT)
    }
    pass("OPC012")
}

private fun pass(id: String) {
    System.out.println("PASS $id")
}
