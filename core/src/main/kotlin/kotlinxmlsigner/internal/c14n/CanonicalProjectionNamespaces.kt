package kotlinxmlsigner.internal.c14n

import java.util.Collections
import kotlinxmlsigner.internal.xml.SNAPSHOT_XML_URI
import kotlinxmlsigner.internal.xml.XmlNamespace

/** Replays emitted declarations/resets; never enumerates the source namespace axis. */
internal class CanonicalProjectionNamespaces(private val budget: CanonicalProjectionBudget) {
    fun merge(parent: Map<String, String>, emitted: List<XmlNamespace>): Map<String, String> {
        if (emitted.isEmpty()) return parent
        var added = 0
        for (binding in emitted) {
            budget.step()
            if (binding.prefix !in parent) added++
        }
        budget.event(parent.size)
        budget.event(added)
        val result = LinkedHashMap(parent)
        for (binding in emitted) {
            budget.step()
            budget.text(binding.uri.length)
            result[binding.prefix] = binding.uri
        }
        return Collections.unmodifiableMap(result)
    }

    companion object {
        /**
         * The empty default and reserved xml binding are standards context, not emitted records.
         */
        val initial: Map<String, String> =
            Collections.unmodifiableMap(linkedMapOf("" to "", "xml" to SNAPSHOT_XML_URI))
    }
}
