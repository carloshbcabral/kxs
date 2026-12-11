package kotlinxmlsigner.internal.fiscal

import kotlinxmlsigner.XmlLimits

internal object Nf3eDocumentReader {
    private val reader = SingleSiteFiscalDocumentReader(SingleSiteFiscalProfile.NF3E)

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
