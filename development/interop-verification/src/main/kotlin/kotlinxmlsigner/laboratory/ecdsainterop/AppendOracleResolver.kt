package kotlinxmlsigner.laboratory.ecdsainterop

import org.apache.xml.security.signature.XMLSignatureInput
import org.apache.xml.security.signature.XMLSignatureNodeInput
import org.apache.xml.security.utils.resolver.ResourceResolver
import org.apache.xml.security.utils.resolver.ResourceResolverContext
import org.apache.xml.security.utils.resolver.ResourceResolverException
import org.apache.xml.security.utils.resolver.ResourceResolverSpi
import org.w3c.dom.Element

/** Claims every URI; unlisted requests cannot reach a global resolver or external IO. */
internal class AppendOracleResolver(private val targets: Map<String, Element>) :
    ResourceResolverSpi() {
    internal var deliveries: Int = 0
        private set

    internal var rejections: Int = 0
        private set

    override fun engineCanResolveURI(context: ResourceResolverContext): Boolean = true

    override fun engineResolveURI(context: ResourceResolverContext): XMLSignatureInput {
        val target = targets[context.uriToResolve] ?: reject(context)
        if (
            context.baseUri != "" ||
                !context.secureValidation ||
                context.attr.ownerDocument !== target.ownerDocument
        ) {
            reject(context)
        }
        deliveries += 1
        val input = XMLSignatureNodeInput(target)
        input.setSecureValidation(true)
        input.setExcludeComments(true)
        input.setMIMEType("text/xml")
        input.setSourceURI(context.uriToResolve)
        return input
    }

    private fun reject(context: ResourceResolverContext): Nothing {
        rejections += 1
        throw ResourceResolverException(
            "utils.resolver.noClass",
            arrayOf(context.uriToResolve, context.baseUri),
            context.uriToResolve,
            context.baseUri,
        )
    }
}

internal fun appendResolverControls(): Unit {
    val document = parseXml("""<control Id="A"/>""".toByteArray(Charsets.UTF_8))
    val resolver = AppendOracleResolver(mapOf("#A" to document.documentElement))
    val unknown =
        listOf(
            "",
            "#missing",
            "#xpointer(id('A'))",
            "https://127.0.0.1:1/never-fetch",
            "file:///append-never-open",
            null,
        )
    val contexts =
        unknown.map { uri ->
            val attribute = uri?.let { value ->
                val created = document.createAttribute("URI")
                created.value = value
                created
            }
            ResourceResolverContext(attribute, "", true)
        } +
            listOf(false, true).map { isSecure ->
                val attribute = document.createAttribute("URI")
                attribute.value = "#A"
                ResourceResolverContext(
                    attribute,
                    if (isSecure) "urn:forbidden-base" else "",
                    isSecure,
                )
            }
    for (context in contexts) {
        var isRejected = false
        try {
            ResourceResolver.resolve(listOf(resolver), context)
        } catch (_: ResourceResolverException) {
            isRejected = true
        }
        check(isRejected) { "APPEND_RESOLVER_CONTROL" }
    }
    check(resolver.deliveries == 0 && resolver.rejections == contexts.size)
}
