package kotlinxmlsigner.internal.xades.policy

import kotlinxmlsigner.internal.xml.dottedAddress
import kotlinxmlsigner.internal.xml.isAbsoluteNamespaceUri
import kotlinxmlsigner.internal.xml.validPort

private const val HTTPS = "https://"
private const val URN = "urn:"

/** Parse only the bounded ASCII forms requested by [PolicyUriRules]. Never resolve a host. */
internal object PlatformPolicyUriParser : PolicyUriParser {
    override fun parse(value: String): PolicyUriFacts? {
        if ('#' in value || !isAbsoluteNamespaceUri(value)) return null
        return when {
            value.startsWith(URN) && value[URN.length] != '/' -> facts("urn", host = null)
            value.startsWith(HTTPS) -> serverHost(value)?.let { facts(scheme = "https", host = it) }
            else -> null
        }
    }

    private fun facts(scheme: String, host: String?): PolicyUriFacts =
        PolicyUriFacts(
            scheme = scheme,
            isAbsolute = true,
            isOpaque = host == null,
            host = host,
            hasUserInfo = false,
            hasFragment = false,
        )

    private fun serverHost(value: String): String? {
        val end = value.indexOfAny(charArrayOf('/', '?'), startIndex = HTTPS.length)
        val authority =
            value.substring(
                startIndex = HTTPS.length,
                endIndex = if (end < 0) value.length else end,
            )
        val port = authority.indexOf(':')
        return when {
            '@' in authority -> null
            // The spelling check already validated the entire bracketed address and port.
            authority.startsWith('[') -> authority.substringBefore(']') + "]"
            port >= 0 && !authority.validPort(port..authority.lastIndex) -> null
            else -> authority.substringBefore(':').takeIf { it.isServerName() }
        }
    }

    // Namespace URIs also permit registry authorities. The policy requires a server name.
    private fun String.isServerName(): Boolean {
        val labels = removeSuffix(".").split('.')
        if (!labels.all { it.isHostLabel() }) return false
        return labels.size == 1 || labels.last().first().isLetter() || dottedAddress(indices)
    }

    private fun String.isHostLabel(): Boolean =
        isNotEmpty() && first() != '-' && last() != '-' && all { it == '-' || it.isLetterOrDigit() }
}
