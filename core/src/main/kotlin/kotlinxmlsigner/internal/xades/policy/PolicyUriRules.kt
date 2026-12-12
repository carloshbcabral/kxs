package kotlinxmlsigner.internal.xades.policy

/** Presence is significant even when the component has no characters. */
internal data class PolicyUriFacts(
    val scheme: String?,
    val isAbsolute: Boolean,
    val isOpaque: Boolean,
    val host: String?,
    val hasUserInfo: Boolean,
    val hasFragment: Boolean,
)

internal fun interface PolicyUriParser {
    fun parse(value: String): PolicyUriFacts?
}

/** Decide which literal identifiers and locations the explicit policy can use. */
internal object PolicyUriRules {
    const val MAX_CHARACTERS = 1024

    fun isIdentifier(value: String, parser: PolicyUriParser): Boolean {
        val uri = inspect(value, parser) ?: return false
        return (uri.scheme == "urn" && uri.isOpaque) || isHttpsLocation(uri)
    }

    fun isLocation(value: String, parser: PolicyUriParser): Boolean =
        inspect(value, parser)?.let(::isHttpsLocation) == true

    private fun inspect(value: String, parser: PolicyUriParser): PolicyUriFacts? {
        if (value.length !in 1..MAX_CHARACTERS || value.any { it !in '!'..'~' }) return null
        return parser.parse(value)?.takeIf { it.isAbsolute && !it.hasFragment }
    }

    private fun isHttpsLocation(uri: PolicyUriFacts): Boolean {
        val host = uri.host
        if (host.isNullOrEmpty()) return false
        // Android can return a host name with underscores where other parsers return no host.
        val isHostAllowed = host.startsWith('[') || '_' !in host
        return uri.scheme == "https" && isHostAllowed && !uri.hasUserInfo
    }
}
