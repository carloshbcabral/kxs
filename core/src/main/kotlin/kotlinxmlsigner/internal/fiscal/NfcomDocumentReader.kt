package kotlinxmlsigner.internal.fiscal

import kotlinxmlsigner.XmlLimits

internal object NfcomDocumentReader {
    private val reader = SingleSiteFiscalDocumentReader(SingleSiteFiscalProfile.NFCOM)

    fun read(
        xml: String,
        form: NfeWireForm,
        expectedAccessKey: String,
        limits: XmlLimits,
        checkpoint: () -> Unit,
    ): NfeDocumentAdmission =
        reader.read(
            xml = xml,
            form = form,
            expectedAccessKey = expectedAccessKey,
            limits = limits,
            checkpoint = checkpoint,
        )
}
