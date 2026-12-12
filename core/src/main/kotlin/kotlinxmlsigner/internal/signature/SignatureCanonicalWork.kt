package kotlinxmlsigner.internal.signature

import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.internal.c14n.CanonicalOutputLimitExceeded
import kotlinxmlsigner.internal.c14n.CanonicalProjectionCollector
import kotlinxmlsigner.internal.c14n.CanonicalSelectionWriter
import kotlinxmlsigner.internal.c14n.InvalidUnicodeSequence
import kotlinxmlsigner.internal.c14n.InvalidXmlCharacter
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.transform.selectedText

/** One shared serialized-byte budget, debited only by actually completed canonical outputs. */
internal class SignatureCanonicalWork(
    private val limits: SignatureOperationLimits,
    private val xmlOutputLimit: Int,
    private val work: XmlSelectionWork,
) {
    private var completedBytes: Int = 0

    fun write(
        selection: XmlNodeSelection,
        method: SignatureCanonicalization,
        isSignedInfo: Boolean,
        projection: CanonicalProjectionCollector? = null,
    ): ByteArray {
        work.checkpoint()
        val component = if (isSignedInfo) limits.maxSignedInfoBytes else limits.maxReferenceBytes
        val remaining = limits.maxCanonicalBytes - completedBytes
        val maximum = minOf(a = component, b = remaining, c = xmlOutputLimit)
        val result =
            try {
                CanonicalSelectionWriter.write(
                    selection = selection,
                    options = method.toCanonicalSelectionOptions(maximum),
                    work = work,
                    projection = projection,
                )
            } catch (_: CanonicalOutputLimitExceeded) {
                exceeded(component = component, remaining = remaining, isSignedInfo = isSignedInfo)
            } catch (_: InvalidXmlCharacter) {
                throw XmlProcessingException(XmlRejection.INVALID_CHARACTER)
            } catch (_: InvalidUnicodeSequence) {
                throw XmlProcessingException(XmlRejection.INVALID_CHARACTER)
            }
        if (result.size > remaining) rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
        completedBytes += result.size
        work.checkpoint()
        return result
    }

    fun decodeReference(selection: XmlNodeSelection): ByteArray {
        val component = limits.maxReferenceBytes
        val remaining = limits.maxCanonicalBytes - completedBytes
        val maximum = minOf(a = component, b = remaining, c = xmlOutputLimit)
        val result =
            try {
                SignatureBase64.decode(
                    lexical = selectedText(selection, work),
                    maximumLexicalCharacters = work.limits.maxSelectionVisits,
                    maximumDecodedBytes = maximum,
                    checkpoint = work.checkpoint,
                )
            } catch (failure: SignatureOperationException) {
                if (failure.reason != SignatureRejection.VALUE_LIMIT) throw failure
                exceeded(component = component, remaining = remaining, isSignedInfo = false)
            }
        completedBytes += result.size
        work.checkpoint()
        return result
    }

    private fun exceeded(component: Int, remaining: Int, isSignedInfo: Boolean): Nothing =
        when {
            remaining <= component && remaining <= xmlOutputLimit ->
                rejectSignature(SignatureRejection.CANONICAL_BYTES_LIMIT)
            xmlOutputLimit <= component -> throw XmlProcessingException(XmlRejection.OUTPUT_LIMIT)
            isSignedInfo -> rejectSignature(SignatureRejection.SIGNED_INFO_LIMIT)
            else -> rejectSignature(SignatureRejection.REFERENCE_BYTES_LIMIT)
        }
}
