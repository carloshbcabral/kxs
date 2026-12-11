package kotlinxmlsigner.internal.reference

import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlIdRegistry
import kotlinxmlsigner.internal.xml.XmlIdValuePolicy
import kotlinxmlsigner.internal.xml.XmlName

/** Binds the reference defaults once. The registry retains only validated XML rules. */
internal class XmlIdPolicy(
    registrations: List<XmlIdRegistration> = emptyList(),
    val isXmlIdProcessing: Boolean = true,
    limits: XmlReferenceLimits = XmlReferenceLimits(),
    checkpoint: () -> Unit = {},
) {
    val registry =
        XmlIdRegistry(
            registrations = registrations,
            isXmlIdProcessing = isXmlIdProcessing,
            limits = limits,
            checkpoint = checkpoint,
        )

    fun valuePolicy(name: XmlName): XmlIdValuePolicy? = registry.valuePolicy(name)
}
