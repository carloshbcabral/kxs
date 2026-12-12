package kotlinxmlsigner.internal.xades.policy

import java.net.URI
import java.net.URISyntaxException

/** Read components without resolving, normalizing or decoding the supplied URI. */
internal object PlatformPolicyUriParser : PolicyUriParser {
    override fun parse(value: String): PolicyUriFacts? =
        try {
            val uri = URI(value)
            PolicyUriFacts(
                scheme = uri.scheme,
                isAbsolute = uri.isAbsolute,
                isOpaque = uri.isOpaque,
                hasHost = uri.host != null,
                hasUserInfo = uri.rawUserInfo != null,
                hasFragment = uri.rawFragment != null,
            )
        } catch (_: URISyntaxException) {
            null
        }
}
