package coverage.publicfiscal

import java.util.concurrent.CancellationException
import kotlinxmlsigner.XmlProcessingException
import kotlinxmlsigner.XmlRejection
import kotlinxmlsigner.fiscal.NfeFiscalException
import kotlinxmlsigner.fiscal.NfeFiscalRejection
import kotlinxmlsigner.fiscal.fiscalFailureBoundary
import kotlinxmlsigner.internal.c14n.CanonicalOutputLimitExceeded
import kotlinxmlsigner.internal.c14n.CanonicalProjectionException
import kotlinxmlsigner.internal.c14n.CanonicalProjectionRejection
import kotlinxmlsigner.internal.c14n.InvalidUnicodeSequence
import kotlinxmlsigner.internal.c14n.InvalidXmlCharacter
import kotlinxmlsigner.internal.fiscal.NfeCancellationException
import kotlinxmlsigner.internal.fiscal.NfeCancellationRejection
import kotlinxmlsigner.internal.fiscal.NfeGenerationException
import kotlinxmlsigner.internal.fiscal.NfeGenerationRejection
import kotlinxmlsigner.internal.fiscal.NfeIntegrityException
import kotlinxmlsigner.internal.fiscal.NfeIntegrityRejection
import kotlinxmlsigner.internal.fiscal.NfeInutilizationTargetException
import kotlinxmlsigner.internal.fiscal.NfeInutilizationTargetRejection
import kotlinxmlsigner.internal.fiscal.NfeSignatureLayoutException
import kotlinxmlsigner.internal.fiscal.NfeSignatureLayoutRejection

internal object ExpandedFiscalCoverageMain {
    @JvmStatic
    fun main(args: Array<String>) {
        val publicProbe = Class.forName("coverage.publicfiscal.CombinedFiscalCoverageMain")
        publicProbe.getMethod("main", Array<String>::class.java).invoke(null, args)
        checkFiscalFailureBoundary()
    }
}

private fun checkFiscalFailureBoundary() {
    checkEngineRejectionMappings()
    checkOtherMappings()
    checkBoundaryPassThrough()
}

private fun checkEngineRejectionMappings() {
    val generation =
        listOf(
            NfeFiscalRejection.CERTIFICATE,
            NfeFiscalRejection.KEY,
            NfeFiscalRejection.KEY,
            NfeFiscalRejection.OUTPUT_LIMIT,
            NfeFiscalRejection.PROVIDER,
        )
    check(generation.size == NfeGenerationRejection.entries.size)
    for ((reason, expected) in NfeGenerationRejection.entries.zip(generation)) {
        expectMapping("generation-" + reason.name, NfeGenerationException(reason), expected)
    }

    val integrity =
        listOf(
            NfeFiscalRejection.CERTIFICATE_MISMATCH,
            NfeFiscalRejection.CERTIFICATE,
            NfeFiscalRejection.KEY,
            NfeFiscalRejection.REFERENCES,
            NfeFiscalRejection.INTEGRITY,
            NfeFiscalRejection.INTEGRITY,
            NfeFiscalRejection.PROVIDER,
        )
    check(integrity.size == NfeIntegrityRejection.entries.size)
    for ((reason, expected) in NfeIntegrityRejection.entries.zip(integrity)) {
        expectMapping("integrity-" + reason.name, NfeIntegrityException(reason), expected)
    }
}

private fun checkOtherMappings() {
    expectMapping(
        "cancellation",
        NfeCancellationException(NfeCancellationRejection.EVENT_IDENTITY),
        NfeFiscalRejection.INVALID_IDENTITY,
    )
    expectMapping(
        "inutilization",
        NfeInutilizationTargetException(NfeInutilizationTargetRejection.REQUEST_ID_MISMATCH),
        NfeFiscalRejection.INVALID_IDENTITY,
    )
    expectMapping(
        "signature-layout",
        NfeSignatureLayoutException(NfeSignatureLayoutRejection.STRUCTURE),
        NfeFiscalRejection.SIGNATURE_LAYOUT,
    )
    expectMapping(
        "projection",
        CanonicalProjectionException(CanonicalProjectionRejection.EVENT_LIMIT),
        NfeFiscalRejection.REFERENCES,
    )
    expectMapping(
        case = "xml-output",
        cause = XmlProcessingException(XmlRejection.OUTPUT_LIMIT),
        expected = NfeFiscalRejection.OUTPUT_LIMIT,
        xmlReason = XmlRejection.OUTPUT_LIMIT,
    )
    expectMapping(
        "canonical-output",
        CanonicalOutputLimitExceeded(),
        NfeFiscalRejection.OUTPUT_LIMIT,
    )
    expectMapping(
        case = "unicode",
        cause = InvalidUnicodeSequence(),
        expected = NfeFiscalRejection.XML,
        xmlReason = XmlRejection.INVALID_CHARACTER,
    )
    expectMapping(
        case = "xml-character",
        cause = InvalidXmlCharacter(),
        expected = NfeFiscalRejection.XML,
        xmlReason = XmlRejection.INVALID_CHARACTER,
    )
}

private fun checkBoundaryPassThrough() {
    val unexpected = IllegalArgumentException("Internal test marker")
    check(
        runCatching { fiscalFailureBoundary<Unit> { throw unexpected } }.exceptionOrNull() ===
            unexpected,
    )
    System.out.println("PASS boundary-unexpected-error")
    val cancelled = CancellationException("Cancellation test marker")
    check(
        runCatching { fiscalFailureBoundary<Unit> { throw cancelled } }.exceptionOrNull() ===
            cancelled,
    )
    System.out.println("PASS boundary-cancellation-propagation")
    val result = Any()
    check(fiscalFailureBoundary { result } === result)
    System.out.println("PASS boundary-success")
}

private fun expectMapping(
    case: String,
    cause: IllegalArgumentException,
    expected: NfeFiscalRejection,
    xmlReason: XmlRejection? = null,
) {
    val actual = runCatching { fiscalFailureBoundary<Unit> { throw cause } }.exceptionOrNull()
    check(
        actual is NfeFiscalException && actual.reason == expected && actual.xmlReason == xmlReason,
    ) {
        "Unexpected translation for boundary case $case: ${actual ?: "no exception"}"
    }
    System.out.println("PASS boundary-" + case.lowercase().replace(oldChar = '_', newChar = '-'))
}
