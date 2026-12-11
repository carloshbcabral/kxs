package kotlinxmlsigner

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.signature.SigningCertificateInput
import kotlinxmlsigner.internal.xades.attachment.ArchiveAppendOperation

private const val MAXIMUM_ARCHIVE_ID_LENGTH = 64
private const val MAXIMUM_ARCHIVE_TOKEN_BYTES = 65_536
private const val MAXIMUM_ARCHIVE_CRL_BYTES = 131_072
private const val ARCHIVE_MATERIAL_SIZE = "ARCHIVE_MATERIAL_SIZE"

/** One pre-issued token and its adjacent, unassessed issuer evidence. */
@Suppress("LibraryEntitiesShouldNotBePublic")
public class XmlBaselineArchiveMaterial(
    id: String,
    tokenDer: ByteArray,
    issuerDer: ByteArray,
    crlDer: ByteArray,
) {
    init {
        require(id.length in 1..MAXIMUM_ARCHIVE_ID_LENGTH && id.first().isArchiveIdLetter()) {
            "ARCHIVE_ID"
        }
        require(id.all { it.isArchiveIdLetter() || it in '0'..'9' || it == '-' || it == '_' }) {
            "ARCHIVE_ID"
        }
        require(tokenDer.size in 1..MAXIMUM_ARCHIVE_TOKEN_BYTES) { ARCHIVE_MATERIAL_SIZE }
        require(issuerDer.size in 1..SigningCertificateInput.MAXIMUM_BYTES) {
            ARCHIVE_MATERIAL_SIZE
        }
        require(crlDer.size in 1..MAXIMUM_ARCHIVE_CRL_BYTES) { ARCHIVE_MATERIAL_SIZE }
    }

    internal val id: String = id
    internal val evidenceId: String = "$id-evidence"
    internal val token: ByteArray = tokenDer.copyOf()
    internal val issuer: ByteArray = issuerDer.copyOf()
    internal val crl: ByteArray = crlDer.copyOf()

    /** Tests the exact owned issuer candidate against an independently supplied DER certificate. */
    public fun matchesIssuerDer(certificateDer: ByteArray): Boolean =
        issuer.contentEquals(certificateDer)
}

/** The reopened document and the exact ordered, unassessed archive inputs from that document. */
// The library issues this checked structural snapshot without a generated copy API.
@Suppress("LibraryEntitiesShouldNotBePublic", "UseDataClass")
public class XmlBaselineArchiveAttachment
internal constructor(
    /**
     * Complete structurally checked XML requiring independent timestamp and evidence assessment.
     */
    public val unassessedXml: String,
    stamps: List<XmlBaselineArchiveTimestamp>,
) {
    /** Reopened archive inputs in document order, including the newest timestamp. */
    public val unassessedArchives: List<XmlBaselineArchiveTimestamp> = snapshotList(stamps)
}

/** Owns a document and the application's exact Baseline signature and payload selections. */
@Suppress("LibraryEntitiesShouldNotBePublic")
public class XmlBaselineArchiveTarget
internal constructor(
    private val xml: String,
    signingCertificateDer: ByteArray,
    private val requiredPayload: XmlPayloadRequirement,
    private val signature: XmlSignatureSelection.At,
    private val ids: XmlSignatureIdPolicy,
    private val workerDispatcher: CoroutineDispatcher,
) {
    private val signer: ByteArray

    init {
        require(signingCertificateDer.size in 1..SigningCertificateInput.MAXIMUM_BYTES) {
            "ARCHIVE_XML_SIGNER_SIZE"
        }
        signer = signingCertificateDer.copyOf()
    }

    /** Creates a target using the default worker for bounded XML operations. */
    public constructor(
        xml: String,
        signingCertificateDer: ByteArray,
        requiredPayload: XmlPayloadRequirement,
        signature: XmlSignatureSelection.At,
        ids: XmlSignatureIdPolicy,
    ) : this(
        xml = xml,
        signingCertificateDer = signingCertificateDer,
        requiredPayload = requiredPayload,
        signature = signature,
        ids = ids,
        workerDispatcher = Dispatchers.Default,
    )

    /**
     * Appends an unassessed initial archive or one renewal, verifies the XML, and preserves all
     * earlier archive inputs. Evidence authentication and trust belong to the caller.
     */
    public suspend fun attachUnassessedArchive(
        material: XmlBaselineArchiveMaterial,
        previousArchiveExpected: Boolean,
        limits: XmlTimestampLimits = XmlTimestampLimits(),
    ): XmlBaselineArchiveAttachment =
        withContext(workerDispatcher) {
            val operation =
                ArchiveAppendOperation(
                    original = xml,
                    signer = signer,
                    payload = requiredPayload,
                    signature = signature,
                    ids = ids,
                    limits = limits,
                )
            operation.append(material, expectedPriorCount = if (previousArchiveExpected) 1 else 0)
        }
}

private fun Char.isArchiveIdLetter(): Boolean = this in 'a'..'z' || this in 'A'..'Z'
