package kotlinxmlsigner.internal.saml

import java.time.Instant
import java.time.format.DateTimeParseException
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlSamlMetadataEntityCoverage
import kotlinxmlsigner.XmlSamlMetadataEntityRejection
import kotlinxmlsigner.XmlSamlMetadataEntitySelection
import kotlinxmlsigner.internal.c14n.CanonicalProjectedElement
import kotlinxmlsigner.internal.payload.PayloadQueryBudget
import kotlinxmlsigner.internal.payload.PayloadReadContext

private const val MAXIMUM_EXPIRY_CHARACTERS = 64

/** Searches only direct descriptor children of the authenticated group projection. */
internal class SamlMetadataEntitySelection(
    private val readContext: PayloadReadContext,
    private val work: PayloadQueryBudget,
) {
    fun select(
        covering: CanonicalProjectedElement,
        location: XmlElementLocation,
        entityId: String,
        at: Instant,
    ): XmlSamlMetadataEntitySelection {
        val pending = ArrayDeque<MetadataNode>()
        pending.addLast(MetadataNode(covering, MetadataValidity()))
        var selected: MetadataNode? = null
        while (pending.isNotEmpty()) {
            work.step()
            val (element, inherited) = pending.removeLast()
            val validity = validity(element, inherited)
            if (element.name.localName == "EntityDescriptor") {
                val id = attribute(element, "entityID")
                work.step(id?.run { length.toLong() } ?: 0L)
                if (id == entityId) {
                    if (selected != null) return rejected(XmlSamlMetadataEntityRejection.AMBIGUOUS)
                    selected = MetadataNode(element, validity)
                }
            } else {
                addMembers(element, pending, validity)
            }
        }
        return admit(selected = selected, covering = covering, location = location, at = at)
    }

    private fun addMembers(
        group: CanonicalProjectedElement,
        pending: ArrayDeque<MetadataNode>,
        validity: MetadataValidity,
    ) {
        for (child in group.children.asReversed()) {
            work.step()
            if (child is CanonicalProjectedElement && isDescriptor(child)) {
                pending.addLast(MetadataNode(child, validity))
            }
        }
    }

    private fun admit(
        selected: MetadataNode?,
        covering: CanonicalProjectedElement,
        location: XmlElementLocation,
        at: Instant,
    ): XmlSamlMetadataEntitySelection {
        if (selected == null) return rejected(XmlSamlMetadataEntityRejection.NO_MATCH)
        val validity = selected.validity
        val deadline = validity.deadline
        return when {
            validity.isInvalid -> {
                rejected(XmlSamlMetadataEntityRejection.INVALID_VALIDITY)
            }
            deadline != null && at >= deadline -> {
                rejected(XmlSamlMetadataEntityRejection.EXPIRED)
            }
            else -> {
                val coverage =
                    if (selected.element === covering) {
                        XmlSamlMetadataEntityCoverage.DIRECT
                    } else {
                        XmlSamlMetadataEntityCoverage.INHERITED
                    }
                XmlSamlMetadataEntitySelection.Selected(
                    entity = readContext.element(selected.element, work),
                    coveringDescriptor = location,
                    coverage = coverage,
                    validUntil = deadline,
                )
            }
        }
    }

    private fun validity(
        element: CanonicalProjectedElement,
        inherited: MetadataValidity,
    ): MetadataValidity {
        val text = if (inherited.isInvalid) null else attribute(element, "validUntil")
        val localText = text ?: return inherited
        val local = boundedDeadline(localText)
        return if (local == null) {
            MetadataValidity(isInvalid = true)
        } else {
            MetadataValidity(
                deadline = inherited.deadline?.let { minOf(a = it, b = local) } ?: local,
            )
        }
    }

    private fun attribute(element: CanonicalProjectedElement, localName: String): String? =
        element.attributes
            .firstOrNull { attribute ->
                work.step()
                attribute.name.namespaceUri.isEmpty() && attribute.name.localName == localName
            }
            ?.value
}

private fun isDescriptor(element: CanonicalProjectedElement): Boolean =
    element.name.namespaceUri == METADATA_NAMESPACE && element.name.localName in descriptorNames

private val descriptorNames = setOf("EntityDescriptor", "EntitiesDescriptor")

private fun rejected(reason: XmlSamlMetadataEntityRejection): XmlSamlMetadataEntitySelection =
    XmlSamlMetadataEntitySelection.Rejected(reason)

private data class MetadataValidity(val deadline: Instant? = null, val isInvalid: Boolean = false)

private data class MetadataNode(
    val element: CanonicalProjectedElement,
    val validity: MetadataValidity,
)

private fun boundedDeadline(value: String): Instant? =
    if (value.length > MAXIMUM_EXPIRY_CHARACTERS) {
        null
    } else {
        try {
            Instant.parse(value)
        } catch (_: DateTimeParseException) {
            null
        }
    }
