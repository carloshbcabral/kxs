package kotlinxmlsigner.internal.signature

import java.util.Collections
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Reads only the admitted six algorithms and the Exclusive PrefixList parameter. */
internal class SignatureCanonicalizationParser(private val tree: SignatureTree) {
    fun parse(key: XmlNodeKey): SignatureCanonicalization {
        val attributes = tree.attributes(key, setOf("Algorithm"))
        val uri = attributes["Algorithm"] ?: rejectSignature(SignatureRejection.STRUCTURE)
        val method =
            SignatureAlgorithms.canonicalization(uri)
                ?: rejectSignature(SignatureRejection.UNSUPPORTED_CANONICALIZATION)
        val parameters = tree.elements(key, SignatureRejection.UNSUPPORTED_PARAMETERS)
        if (parameters.isEmpty()) return method
        if (method.inclusivePrefixes == null || parameters.size != 1) unsupported()
        val parameter = parameters.single()
        val node = tree.snapshot.element(parameter)
        if (
            node.name.namespaceUri != SignatureAlgorithms.EXCLUSIVE_NAMESPACE ||
                node.name.localName != "InclusiveNamespaces"
        ) {
            unsupported()
        }
        val values =
            tree.attributes(
                key = parameter,
                allowed = setOf("PrefixList"),
                rejection = SignatureRejection.UNSUPPORTED_PARAMETERS,
            )
        val prefixList = values["PrefixList"] ?: unsupported()
        if (tree.elements(parameter, SignatureRejection.UNSUPPORTED_PARAMETERS).isNotEmpty()) {
            unsupported()
        }
        return method.copy(inclusivePrefixes = prefixes(prefixList))
    }

    private fun prefixes(value: String): Set<String> {
        val result = LinkedHashSet<String>()
        var start = 0
        for (index in value.indices) {
            tree.work.selectionVisit()
            if (isSignatureWhitespace(value[index])) {
                addPrefix(value.substring(startIndex = start, endIndex = index), result)
                start = index + 1
            }
        }
        addPrefix(value.substring(start), result)
        return Collections.unmodifiableSet(result)
    }

    private fun addPrefix(value: String, result: MutableSet<String>): Unit {
        if (value.isEmpty()) return
        if (value != "#default") {
            tree.requireNcName(value, SignatureRejection.UNSUPPORTED_PARAMETERS)
        }
        result.add(value)
    }

    private fun unsupported(): Nothing = rejectSignature(SignatureRejection.UNSUPPORTED_PARAMETERS)
}
