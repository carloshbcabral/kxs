package kotlinxmlsigner.laboratory.ecdsainterop

import java.util.Base64
import java.util.HexFormat
import javax.xml.XMLConstants
import org.apache.xml.security.signature.XMLSignature
import org.apache.xml.security.signature.XMLSignatureByteInput
import org.apache.xml.security.signature.XMLSignatureInput
import org.apache.xml.security.utils.resolver.ResourceResolver
import org.apache.xml.security.utils.resolver.ResourceResolverContext
import org.apache.xml.security.utils.resolver.ResourceResolverException
import org.apache.xml.security.utils.resolver.ResourceResolverSpi
import org.w3c.dom.Element
import org.w3c.dom.Node

internal const val DETACHED_EXPECTED_URI: String = "urn:kxs:detached:payload"
private const val EXCLUSIVE: String = "http://www.w3.org/2001/10/xml-exc-c14n#"
private const val SHA256: String = "http://www.w3.org/2001/04/xmlenc#sha256"
private const val ALGORITHM: String = "Algorithm"
private const val SIGNED_INFO: String = "SignedInfo"
private const val SIGNATURE_VALUE: String = "SignatureValue"
private const val CANONICALIZATION_METHOD: String = "CanonicalizationMethod"
private const val SIGNATURE_METHOD: String = "SignatureMethod"
private const val REFERENCE: String = "Reference"
private const val DIGEST_METHOD: String = "DigestMethod"
private const val DIGEST_VALUE: String = "DigestValue"
private const val SHA256_BYTES: Int = 32
private const val BASE64_INPUT_BLOCK: Int = 3
private const val BASE64_OUTPUT_BLOCK: Int = 4

/** Fresh signature-only, Reference-only and full native instances for each scenario. */
internal fun detachedObservations(work: DetachedOracleWork): List<DetachedNativeObservation> =
    DetachedScenario.entries.map { scenario ->
        System.err.println("ORACLE_CASE_BEGIN\t${work.capture.id}\t${scenario.name}")
        try {
            observeDetached(work = work, scenario = scenario)
        } finally {
            System.err.println("ORACLE_CASE_END\t${work.capture.id}\t${scenario.name}")
        }
    }

private fun observeDetached(
    work: DetachedOracleWork,
    scenario: DetachedScenario,
): DetachedNativeObservation {
    val checks =
        DetachedNativeOperation.entries.map { operation ->
            freshDetachedCheck(work = work, scenario = scenario, operation = operation)
        }
    val signature = checks[0]
    val reference = checks[1]
    val full = checks[2]
    check(signature.isValid == (scenario != DetachedScenario.SIGNED_INFO_TAMPER))
    check(reference.isValid == (scenario != DetachedScenario.PAYLOAD_TAMPER))
    check(full.isValid == (scenario == DetachedScenario.ORIGINAL))
    check(checks.all { it.canonicalSha256 == signature.canonicalSha256 })
    check(checks.all { it.signatureSha256 == signature.signatureSha256 })
    val deliveries = if (scenario == DetachedScenario.SIGNED_INFO_TAMPER) 1 else 2
    val receipt =
        DetachedResolverReceipt(
            claims = checks.sumOf { it.resolver.claims },
            deliveries = checks.sumOf { it.resolver.deliveries },
            bytes = checks.sumOf { it.resolver.bytes },
            hashes = checks.flatMap { it.resolver.hashes },
            rejections = checks.sumOf { it.resolver.rejections },
        )
    val resource = detachedScenarioBytes(original = work.resource, scenario = scenario)
    val actualHash = creationHash(resource)
    check(receipt.claims == deliveries && receipt.deliveries == deliveries)
    check(receipt.rejections == 0)
    check(receipt.bytes == resource.size.toLong() * deliveries.toLong())
    check(receipt.hashes.size == deliveries && receipt.hashes.all { it == actualHash })
    return DetachedNativeObservation(
        scenario = scenario,
        isSignatureValid = signature.isValid,
        isReferenceValid = reference.isValid,
        isFullValid = full.isValid,
        resolvedSha256 = actualHash,
        canonicalSha256 = signature.canonicalSha256,
        signatureSha256 = signature.signatureSha256,
        resolver = receipt,
    )
}

private fun freshDetachedCheck(
    work: DetachedOracleWork,
    scenario: DetachedScenario,
    operation: DetachedNativeOperation,
): DetachedNativeCheck {
    val document = parseXml(work.xml)
    val root = signatureElement(document)
    check(root === document.documentElement)
    checkDetachedShape(root = root, capture = work.capture)
    if (scenario == DetachedScenario.SIGNED_INFO_TAMPER) {
        root
            .child(namespace = DS, local = SIGNED_INFO)
            .setAttributeNS(null, "Id", "modified-signedinfo")
    }
    val resource = detachedScenarioBytes(original = work.resource, scenario = scenario)
    val resolver = ClosedDetachedResolver(expectedUri = DETACHED_EXPECTED_URI, resource = resource)
    val signature = XMLSignature(root, "", true)
    signature.addResourceResolver(resolver)
    val signedInfo = signature.signedInfo
    val canonical = signedInfo.canonicalizedOctetStream
    val signatureBytes = signature.signatureValue
    val isValid =
        when (operation) {
            DetachedNativeOperation.SIGNATURE -> {
                val algorithm = signedInfo.signatureAlgorithm
                algorithm.initVerify(work.key)
                algorithm.update(canonical)
                algorithm.verify(signatureBytes)
            }
            DetachedNativeOperation.REFERENCE -> {
                signedInfo.verifyReferences()
            }
            DetachedNativeOperation.FULL -> {
                signature.checkSignatureValue(work.key)
            }
        }
    val receipt = resolver.receipt()
    val expectedDeliveries =
        if (operation == DetachedNativeOperation.SIGNATURE) {
            0
        } else if (
            operation == DetachedNativeOperation.FULL &&
                scenario == DetachedScenario.SIGNED_INFO_TAMPER
        ) {
            0
        } else {
            1
        }
    check(receipt.deliveries == expectedDeliveries && receipt.claims == expectedDeliveries)
    return DetachedNativeCheck(
        isValid = isValid,
        canonicalSha256 = creationHash(canonical),
        signatureSha256 = creationHash(signatureBytes),
        resolver = receipt,
    )
}

private fun detachedScenarioBytes(original: ByteArray, scenario: DetachedScenario): ByteArray {
    if (scenario != DetachedScenario.PAYLOAD_TAMPER) return original.copyOf()
    val mutated = if (original.isEmpty()) byteArrayOf(1) else original.copyOf()
    if (original.isNotEmpty()) mutated[0] = (mutated[0].toInt() xor 1).toByte()
    return mutated
}

private fun checkDetachedShape(root: Element, capture: DetachedCapture): Unit {
    checkDetachedElement(
        element = root,
        local = "Signature",
        attributes = emptySet(),
        childNames = listOf(SIGNED_INFO, SIGNATURE_VALUE),
    )
    val signedInfo = root.child(namespace = DS, local = SIGNED_INFO)
    checkDetachedElement(
        element = signedInfo,
        local = SIGNED_INFO,
        attributes = emptySet(),
        childNames = listOf(CANONICALIZATION_METHOD, SIGNATURE_METHOD, REFERENCE),
    )
    val canonicalization = signedInfo.child(namespace = DS, local = CANONICALIZATION_METHOD)
    checkDetachedElement(
        element = canonicalization,
        local = CANONICALIZATION_METHOD,
        attributes = setOf(ALGORITHM),
        childNames = emptyList(),
    )
    check(canonicalization.getAttribute(ALGORITHM) == EXCLUSIVE)
    val method = signedInfo.child(namespace = DS, local = SIGNATURE_METHOD)
    checkDetachedElement(
        element = method,
        local = SIGNATURE_METHOD,
        attributes = setOf(ALGORITHM),
        childNames = emptyList(),
    )
    check(method.getAttribute(ALGORITHM) == capture.recipe.key.signatureUri)
    checkDetachedReference(
        reference = signedInfo.child(namespace = DS, local = REFERENCE),
        capture = capture,
    )
    val value = root.child(namespace = DS, local = SIGNATURE_VALUE)
    checkDetachedElement(
        element = value,
        local = SIGNATURE_VALUE,
        attributes = emptySet(),
        childNames = emptyList(),
        text = true,
    )
    detachedBase64(element = value, expectedBytes = capture.recipe.key.signatureBytes)
}

private fun checkDetachedReference(reference: Element, capture: DetachedCapture): Unit {
    checkDetachedElement(
        element = reference,
        local = REFERENCE,
        attributes = setOf("URI"),
        childNames = listOf(DIGEST_METHOD, DIGEST_VALUE),
    )
    check(reference.getAttribute("URI") == DETACHED_EXPECTED_URI)
    val method = reference.child(namespace = DS, local = DIGEST_METHOD)
    checkDetachedElement(
        element = method,
        local = DIGEST_METHOD,
        attributes = setOf(ALGORITHM),
        childNames = emptyList(),
    )
    check(method.getAttribute(ALGORITHM) == SHA256)
    val value = reference.child(namespace = DS, local = DIGEST_VALUE)
    checkDetachedElement(
        element = value,
        local = DIGEST_VALUE,
        attributes = emptySet(),
        childNames = emptyList(),
        text = true,
    )
    val digest = detachedBase64(element = value, expectedBytes = SHA256_BYTES)
    val hex = HexFormat.of().formatHex(digest)
    check(hex == capture.recipe.payload.sha256)
}

private fun checkDetachedElement(
    element: Element,
    local: String,
    attributes: Set<String>,
    childNames: List<String>,
    text: Boolean = false,
): Unit {
    check(element.namespaceURI == DS && element.localName == local)
    val actual = element.children()
    check(actual.all { it.namespaceURI == DS })
    check(actual.map { it.localName } == childNames)
    for (index in 0 until element.attributes.length) {
        val attribute = element.attributes.item(index)
        if (attribute.namespaceURI != XMLConstants.XMLNS_ATTRIBUTE_NS_URI) {
            check(attribute.namespaceURI.isNullOrEmpty())
            check(attribute.nodeName in attributes)
        }
    }
    check(attributes.all { element.hasAttribute(it) })
    for (index in 0 until element.childNodes.length) {
        val child = element.childNodes.item(index)
        if (child.nodeType != Node.ELEMENT_NODE) {
            check(child.nodeType == Node.TEXT_NODE)
            if (!text) check(child.textContent.isBlank())
        }
    }
}

private fun detachedBase64(element: Element, expectedBytes: Int): ByteArray {
    val lexical = element.textContent
    val compact = lexical.filterNot { it == ' ' || it == '\t' || it == '\r' || it == '\n' }
    val expectedCharacters =
        ((expectedBytes + BASE64_INPUT_BLOCK - 1) / BASE64_INPUT_BLOCK) * BASE64_OUTPUT_BLOCK
    check(compact.length == expectedCharacters)
    val bytes = Base64.getDecoder().decode(compact)
    check(bytes.size == expectedBytes)
    return bytes
}

/** Claims every URI, and proves that unknown identifiers cannot fall back to a global resolver. */
internal fun detachedResolverControls(): Unit {
    val document = parseXml("<control/>".toByteArray(Charsets.UTF_8))
    val unknown =
        listOf(
            "urn:kxs:detached:unknown",
            "file:///kxs-detached-never-open",
            "https://127.0.0.1:1/kxs-never-fetch",
            "#outside",
            null,
        )
    for (uri in unknown) {
        val attribute = uri?.let { token ->
            val value = document.createAttribute("URI")
            value.value = token
            value
        }
        val context = ResourceResolverContext(attribute, "", true)
        val resolver =
            ClosedDetachedResolver(expectedUri = DETACHED_EXPECTED_URI, resource = byteArrayOf())
        var isRejected = false
        try {
            ResourceResolver.resolve(listOf(resolver), context)
        } catch (_: ResourceResolverException) {
            isRejected = true
        }
        check(isRejected)
        val receipt = resolver.receipt()
        check(receipt.claims == 1 && receipt.rejections == 1 && receipt.deliveries == 0)
    }
    System.out.println("DETACHED_RESOLVER_CLOSED_CONTROLS_PASS_CASES5")
}

private class ClosedDetachedResolver(
    private val expectedUri: String,
    resource: ByteArray,
) : ResourceResolverSpi() {
    private val frozen: ByteArray = resource.copyOf()
    private val lock: Any = Any()
    private val delivered: MutableList<ByteArray> = ArrayList()
    private var claims: Int = 0
    private var rejections: Int = 0

    override fun engineCanResolveURI(context: ResourceResolverContext): Boolean =
        synchronized(lock) {
            claims++
            true
        }

    override fun engineResolveURI(context: ResourceResolverContext): XMLSignatureInput =
        synchronized(lock) {
            if (
                context.uriToResolve != expectedUri ||
                    context.baseUri != "" ||
                    !context.secureValidation
            ) {
                rejections++
                throw ResourceResolverException(
                    "utils.resolver.noClass",
                    arrayOf(context.uriToResolve, context.baseUri),
                    context.uriToResolve,
                    context.baseUri,
                )
            }
            check(delivered.isEmpty())
            val owned = frozen.copyOf()
            check(owned !== frozen)
            delivered.add(owned)
            val input = XMLSignatureByteInput(owned)
            input.setSecureValidation(true)
            input.setSourceURI(expectedUri)
            input.setMIMEType("application/octet-stream")
            input
        }

    fun receipt(): DetachedResolverReceipt =
        synchronized(lock) {
            DetachedResolverReceipt(
                claims = claims,
                deliveries = delivered.size,
                bytes = delivered.sumOf { it.size.toLong() },
                hashes = delivered.map { creationHash(it) },
                rejections = rejections,
            )
        }
}

internal enum class DetachedScenario {
    ORIGINAL,
    PAYLOAD_TAMPER,
    SIGNED_INFO_TAMPER,
}

private enum class DetachedNativeOperation {
    SIGNATURE,
    REFERENCE,
    FULL,
}

private data class DetachedNativeCheck(
    val isValid: Boolean,
    val canonicalSha256: String,
    val signatureSha256: String,
    val resolver: DetachedResolverReceipt,
)

internal data class DetachedResolverReceipt(
    val claims: Int,
    val deliveries: Int,
    val bytes: Long,
    val hashes: List<String>,
    val rejections: Int,
)

internal data class DetachedNativeObservation(
    val scenario: DetachedScenario,
    val isSignatureValid: Boolean,
    val isReferenceValid: Boolean,
    val isFullValid: Boolean,
    val resolvedSha256: String,
    val canonicalSha256: String,
    val signatureSha256: String,
    val resolver: DetachedResolverReceipt,
)
