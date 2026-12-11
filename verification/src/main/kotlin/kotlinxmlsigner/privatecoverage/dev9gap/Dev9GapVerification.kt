package kotlinxmlsigner.privatecoverage.dev9gap

import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlRequiredNamespaceBinding
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureSelection
import kotlinxmlsigner.XmlSignatureVerification
import kotlinxmlsigner.XmlSignatureVerifier

internal const val GAP_ENV_NS: String = "urn:env"
internal const val GAP_PAYLOAD_NS: String = "urn:payload"
private const val GAP_DSIG_NS: String = "http://www.w3.org/2000/09/xmldsig#"
internal const val GAP_PAYLOAD_CHILD: Int = 0
private const val GAP_SIGNATURE_CHILD: Int = 2
private const val GAP_MISSING_CHILD: Int = 3
private const val GAP_ONE: Int = 1
private const val GAP_REFERENCE_ANCHOR: String = """<ds:Reference URI="#p1">"""

internal suspend fun verifyGap(
    spec: GapSpec,
    inputs: GapInputs,
    workerDispatcher: CoroutineDispatcher,
): XmlSignatureVerification =
    gapVerifier(spec = spec, workerDispatcher = workerDispatcher)
        .verify(
            xml = gapXml(spec, inputs.xml),
            key = inputs.key,
            requiredPayload = payloadRequirement(),
            signatureSelection = gapSelection(spec),
            idPolicy = gapIdPolicy(spec),
        )

internal fun gapXml(spec: GapSpec, xml: String): String {
    if (spec.mode != GapMode.URI_HEX) return xml
    val index = xml.indexOf(GAP_REFERENCE_ANCHOR)
    check(index >= 0 && xml.indexOf(GAP_REFERENCE_ANCHOR, index + GAP_REFERENCE_ANCHOR.length) < 0)
    val character = checkNotNull(spec.invalidHex)
    return xml.replace(
        oldValue = GAP_REFERENCE_ANCHOR,
        newValue = """<ds:Reference URI="#p1%${character}0">""",
        ignoreCase = false,
    )
}

private fun gapVerifier(
    spec: GapSpec,
    workerDispatcher: CoroutineDispatcher,
): XmlSignatureVerifier =
    when (spec.mode) {
        GapMode.NAMESPACE_QUOTA ->
            XmlSignatureVerifier(
                receiptLimits = XmlSignatureReceiptLimits(maxRequiredNamespaceBindings = GAP_ONE),
                workerDispatcher = workerDispatcher,
            )
        GapMode.ID_QUOTA ->
            XmlSignatureVerifier(
                referenceLimits = XmlSignatureReferenceLimits(maxRegistryEntries = GAP_ONE),
                workerDispatcher = workerDispatcher,
            )
        GapMode.DEPTH_QUOTA ->
            XmlSignatureVerifier(
                xmlLimits = XmlLimits(maxDepth = GAP_ONE),
                workerDispatcher = workerDispatcher,
            )
        GapMode.CONTROL,
        GapMode.NON_SIGNATURE,
        GapMode.MISSING_SELECTION,
        GapMode.URI_HEX -> XmlSignatureVerifier(workerDispatcher = workerDispatcher)
    }

private fun gapSelection(spec: GapSpec): XmlSignatureSelection =
    XmlSignatureSelection.At(
        location =
            when (spec.mode) {
                GapMode.NON_SIGNATURE -> payloadLocation()
                GapMode.MISSING_SELECTION -> signatureLocation(GAP_MISSING_CHILD)
                GapMode.CONTROL,
                GapMode.NAMESPACE_QUOTA,
                GapMode.ID_QUOTA,
                GapMode.DEPTH_QUOTA,
                GapMode.URI_HEX -> signatureLocation(GAP_SIGNATURE_CHILD)
            },
    )

private fun signatureLocation(child: Int): XmlElementLocation =
    XmlElementLocation(
        elementPath = listOf(child),
        expectedName = XmlExpandedName(namespaceUri = GAP_DSIG_NS, localName = "Signature"),
        expectedParentName = envelopeName(),
    )

private fun payloadLocation(): XmlElementLocation =
    XmlElementLocation(
        elementPath = listOf(GAP_PAYLOAD_CHILD),
        expectedName = XmlExpandedName(namespaceUri = GAP_PAYLOAD_NS, localName = "Payload"),
        expectedParentName = envelopeName(),
    )

private fun envelopeName(): XmlExpandedName =
    XmlExpandedName(namespaceUri = GAP_ENV_NS, localName = "Envelope")

private fun payloadRequirement(): XmlPayloadRequirement {
    val location = payloadLocation()
    return XmlPayloadRequirement(
        location = location,
        requiredNamespaceBindings =
            listOf(
                XmlRequiredNamespaceBinding(
                    at = location,
                    prefix = "e",
                    expectedNamespaceUri = GAP_ENV_NS,
                ),
                XmlRequiredNamespaceBinding(
                    at = location,
                    prefix = "p",
                    expectedNamespaceUri = GAP_PAYLOAD_NS,
                ),
            ),
    )
}

private fun gapIdPolicy(spec: GapSpec): XmlSignatureIdPolicy {
    val names = mutableListOf(XmlExpandedName(namespaceUri = "", localName = "Id"))
    if (spec.mode == GapMode.ID_QUOTA) {
        names.add(XmlExpandedName(namespaceUri = "", localName = "secondaryId"))
    }
    return XmlSignatureIdPolicy(registrations = names)
}
