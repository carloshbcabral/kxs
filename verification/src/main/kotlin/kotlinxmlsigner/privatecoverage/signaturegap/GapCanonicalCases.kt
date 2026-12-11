package kotlinxmlsigner.privatecoverage.signaturegap

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCanonicalization
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureShapeParser
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xml.XmlIdRegistration

private const val LARGE_CANONICAL_CAP = 1_048_576
private const val CANCELLED_BASE64_GROUPS = 1_024
private const val CANCELLED_BASE64_LEXICAL_CAP = 4_096
private const val CANCELLED_BASE64_DECODED_CAP = 3_072

internal class GapCanonicalFixture(inputs: GapInputs, checkpoint: () -> Unit) {
    val signedInfoBytes: ByteArray = inputs.bytes("base/signedinfo.c14n")
    val referenceBytes: ByteArray = inputs.bytes("base/reference-0.c14n")
    val work = XmlSelectionWork(limits = XmlReferenceLimits(), checkpoint = checkpoint)
    private val snapshot =
        XmlSnapshot.prepare(
            xml = inputs.bytes("base/source.xml").toString(Charsets.UTF_8),
            idPolicy =
                XmlIdPolicy(
                    registrations = listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")),
                    checkpoint = checkpoint,
                ),
            work = work,
        )
    private val tree = SignatureTree(snapshot, work)
    private val shape =
        SignatureShapeParser(tree, SignatureOperationLimits())
            .parse(checkNotNull(snapshot.findId("sig1")))
    private val descriptor = shape.references.single()
    val signedInfo: XmlNodeSelection =
        XmlNodeSelection.Builder(snapshot, work)
            .includeSubtree(shape.signedInfo)
            .build(shape.signedInfo)
    val reference: XmlNodeSelection =
        XmlReferenceSelection.resolve(
            snapshot = snapshot,
            parsed = descriptor.parsed,
            work = work,
        )
    val signedInfoMethod: SignatureCanonicalization = shape.canonicalization
    val referenceMethod: SignatureCanonicalization =
        checkNotNull(descriptor.transforms.single().canonicalization)
}

internal suspend fun GapSuite.canonicalCases(inputs: GapInputs) {
    canonicalComponentCases(inputs)
    canonicalSharedCases(inputs)
}

private suspend fun GapSuite.canonicalComponentCases(inputs: GapInputs) {
    fun fixture(): GapCanonicalFixture = GapCanonicalFixture(inputs, checkpoint)
    case("SG041") {
        val input = fixture()
        val writer =
            SignatureCanonicalWork(
                SignatureOperationLimits(maxSignedInfoBytes = input.signedInfoBytes.size - 1),
                LARGE_CANONICAL_CAP,
                input.work,
            )
        var published: ByteArray? = null
        expectShape(SignatureRejection.SIGNED_INFO_LIMIT) {
            published = writer.write(input.signedInfo, input.signedInfoMethod, isSignedInfo = true)
        }
        check(published == null)
    }
    case("SG042") {
        val input = fixture()
        val writer =
            SignatureCanonicalWork(
                SignatureOperationLimits(maxReferenceBytes = input.referenceBytes.size - 1),
                LARGE_CANONICAL_CAP,
                input.work,
            )
        var published: ByteArray? = null
        expectShape(SignatureRejection.REFERENCE_BYTES_LIMIT) {
            published = writer.write(input.reference, input.referenceMethod, isSignedInfo = false)
        }
        check(published == null)
    }
    case("SG043") {
        val input = fixture()
        val writer =
            SignatureCanonicalWork(
                SignatureOperationLimits(
                    maxCanonicalBytes = input.signedInfoBytes.size + input.referenceBytes.size - 1,
                ),
                LARGE_CANONICAL_CAP,
                input.work,
            )
        check(
            writer
                .write(input.signedInfo, input.signedInfoMethod, isSignedInfo = true)
                .contentEquals(input.signedInfoBytes),
        )
        var published: ByteArray? = null
        expectShape(SignatureRejection.CANONICAL_BYTES_LIMIT) {
            published = writer.write(input.reference, input.referenceMethod, isSignedInfo = false)
        }
        check(published == null)
    }
}

private suspend fun GapSuite.canonicalSharedCases(inputs: GapInputs) {
    fun fixture(): GapCanonicalFixture = GapCanonicalFixture(inputs, checkpoint)
    case("SG044") {
        val input = fixture()
        val writer =
            SignatureCanonicalWork(
                SignatureOperationLimits(),
                input.referenceBytes.size - 1,
                input.work,
            )
        var published: ByteArray? = null
        expectXml(XmlRejection.OUTPUT_LIMIT) {
            published = writer.write(input.reference, input.referenceMethod, isSignedInfo = false)
        }
        check(published == null)
    }
    case("SG045") {
        val input = fixture()
        val cap = input.signedInfoBytes.size - 1
        val writer =
            SignatureCanonicalWork(
                SignatureOperationLimits(maxSignedInfoBytes = cap, maxCanonicalBytes = cap),
                LARGE_CANONICAL_CAP,
                input.work,
            )
        var published: ByteArray? = null
        expectShape(SignatureRejection.CANONICAL_BYTES_LIMIT) {
            published = writer.write(input.signedInfo, input.signedInfoMethod, isSignedInfo = true)
        }
        check(published == null)
    }
    case("SG046") {
        val input = fixture()
        val writer =
            SignatureCanonicalWork(
                SignatureOperationLimits(
                    maxSignedInfoBytes = input.signedInfoBytes.size,
                    maxReferenceBytes = input.referenceBytes.size,
                    maxCanonicalBytes = input.signedInfoBytes.size + input.referenceBytes.size,
                ),
                LARGE_CANONICAL_CAP,
                input.work,
            )
        check(
            writer
                .write(input.signedInfo, input.signedInfoMethod, isSignedInfo = true)
                .contentEquals(input.signedInfoBytes),
        )
        check(
            writer
                .write(input.reference, input.referenceMethod, isSignedInfo = false)
                .contentEquals(input.referenceBytes),
        )
    }
}

internal suspend fun GapSuite.cancellationCases(inputs: GapInputs) {
    case("SG047") {
        val job = Job()
        job.cancel()
        var published: ByteArray? = null
        expectCancellation {
            published =
                SignatureBase64.decode(
                    lexical = "AAAA".repeat(CANCELLED_BASE64_GROUPS),
                    maximumLexicalCharacters = CANCELLED_BASE64_LEXICAL_CAP,
                    maximumDecodedBytes = CANCELLED_BASE64_DECODED_CAP,
                    checkpoint = { job.ensureActive() },
                )
        }
        check(published == null)
    }
    case("SG048") {
        val input = GapCanonicalFixture(inputs, checkpoint)
        val job = Job()
        job.cancel()
        val cancelledWork =
            XmlSelectionWork(limits = XmlReferenceLimits(), checkpoint = { job.ensureActive() })
        val writer =
            SignatureCanonicalWork(SignatureOperationLimits(), LARGE_CANONICAL_CAP, cancelledWork)
        var published: ByteArray? = null
        expectCancellation {
            published = writer.write(input.signedInfo, input.signedInfoMethod, isSignedInfo = true)
        }
        check(published == null)
    }
}

private fun expectCancellation(action: () -> Unit) {
    try {
        action()
    } catch (_: CancellationException) {
        return
    }
    error("Expected owned-job cancellation.")
}
