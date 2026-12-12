package kotlinxmlsigner.internal.creation

import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.internal.xades.policy.PolicyUriFacts
import kotlinxmlsigner.internal.xades.policy.PolicyUriParser
import kotlinxmlsigner.internal.xades.policy.PolicyUriRules

private fun checkPolicySyntaxLimits() {
    val unexpected = PolicyUriParser { error("Parser called outside policy syntax limits") }
    for (invalid in listOf("", "x".repeat(1025), "x ", "\u001f", "x\u007f", "é", "\uD800")) {
        check(!PolicyUriRules.isIdentifier(invalid, unexpected))
        check(!PolicyUriRules.isLocation(invalid, unexpected))
    }
    for (literal in listOf("!", "~", "https://Example.invalid/%2f".padEnd(1024, '~'))) {
        val received = mutableListOf<String>()
        val unavailable = PolicyUriParser {
            received.add(it)
            null
        }
        check(!PolicyUriRules.isIdentifier(literal, unavailable))
        check(!PolicyUriRules.isLocation(literal, unavailable))
        check(received == listOf(literal, literal))
    }
}

private fun checkPolicyComponents() {
    fun verify(facts: PolicyUriFacts, identifier: Boolean, location: Boolean) {
        val parser = PolicyUriParser { facts }
        check(PolicyUriRules.isIdentifier("literal", parser) == identifier)
        check(PolicyUriRules.isLocation("literal", parser) == location)
    }
    val https =
        PolicyUriFacts(
            "https",
            isAbsolute = true,
            isOpaque = false,
            host = "example.invalid",
            hasUserInfo = false,
            hasFragment = false,
        )
    verify(https, identifier = true, location = true)
    verify(https.copy(host = "[::1]"), identifier = true, location = true)
    // A zone identifier is part of a parsed IP literal, not a DNS label.
    verify(https.copy(host = "[fe80::1%25net_1]"), identifier = true, location = true)
    for (invalid in
        listOf(
            https.copy(scheme = null),
            https.copy(scheme = "HTTPS"),
            https.copy(scheme = "http"),
            https.copy(isAbsolute = false),
            https.copy(host = null),
            https.copy(host = ""),
            https.copy(host = "bad_host.invalid"),
            https.copy(host = "example.bad_host"),
            https.copy(hasUserInfo = true),
            https.copy(hasFragment = true),
        )) {
        verify(invalid, identifier = false, location = false)
    }
    val urn = https.copy(scheme = "urn", isOpaque = true, host = null)
    val name = "https://example.invalid/policy_one?id=a_b"
    check(PolicyUriRules.isIdentifier(name, PolicyUriParser { https }))
    check(PolicyUriRules.isLocation(name, PolicyUriParser { https }))
    check(PolicyUriRules.isIdentifier("urn:x:policy_one", PolicyUriParser { urn }))
    verify(urn, identifier = true, location = false)
    verify(urn.copy(scheme = "URN"), identifier = false, location = false)
    verify(urn.copy(isOpaque = false), identifier = false, location = false)
    verify(urn.copy(hasFragment = true), identifier = false, location = false)
}

private fun checkPolicyFailure(stop: IllegalStateException) {
    val parser = PolicyUriParser { throw stop }
    for (identifier in listOf(true, false)) {
        try {
            if (identifier) PolicyUriRules.isIdentifier("urn:x", parser)
            else PolicyUriRules.isLocation("https://example.invalid", parser)
            error("Policy parser failure ignored")
        } catch (failure: IllegalStateException) {
            check(failure === stop)
        }
    }
}

internal fun checkPolicyUris() {
    checkPolicySyntaxLimits()
    checkPolicyComponents()
    checkPolicyFailure(CancellationException("Stop while reading policy URI"))
    checkPolicyFailure(IllegalStateException("Parser unavailable"))
    println("Checked policy URI limits, components and parser failure propagation.")
}
