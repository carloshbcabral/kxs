package kotlinxmlsigner.internal.creation

import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.xades.IssuerNameRules
import kotlinxmlsigner.internal.xades.IssuerRdn
import kotlinxmlsigner.internal.xades.ProfileSemanticFailure

private fun expectIssuerFailure(unsupported: Boolean = false, action: () -> Unit) {
    val code = if (unsupported) "ISSUER_SERIAL_V2_NAME_SYNTAX" else "ISSUER_SERIAL_V2_INVALID"
    val status =
        if (unsupported) XmlXadesProfileStatus.UNSUPPORTED else XmlXadesProfileStatus.REJECTED
    try {
        action()
        error("Expected $code")
    } catch (failure: ProfileSemanticFailure) {
        check(failure.status == status && failure.code == code && !failure.isCertificateMismatch)
    }
}

private fun checkIssuerLabels() {
    check(IssuerNameRules.country("IT") == "it")
    check(IssuerNameRules.country("bR") == "br")
    for (invalid in listOf("", "I", "ITA", "I0", "éA", "A ", " I")) {
        expectIssuerFailure { IssuerNameRules.country(invalid) }
    }
    for (label in listOf("0", "a", "A-Z", "AZ-09", "a" + "-".repeat(61) + "I")) {
        check(IssuerNameRules.domainComponent(label) == label.lowercase())
    }
    for (invalid in listOf("", "-a", "b-", "a.b", "a_b", "á", "A".repeat(64), "xn--", "xn--x-")) {
        expectIssuerFailure { IssuerNameRules.domainComponent(invalid) }
    }
    for (unsupported in listOf("XN--A", "xn--ABC", "xN--0")) {
        expectIssuerFailure(unsupported = true) { IssuerNameRules.domainComponent(unsupported) }
    }
}

private fun checkDirectoryLengths() {
    fun beforeNfc(text: String, unsupported: Boolean) {
        expectIssuerFailure(unsupported) {
            IssuerNameRules.directoryString(text) { error("Invalid text reached NFC") }
        }
    }
    val supplementary = "\uD83D\uDE00"
    for (invalid in
        listOf(
            "",
            "z".repeat(65),
            supplementary.repeat(65),
            "\uD800".repeat(65),
            "x".repeat(64) + "\u0301",
        )) {
        beforeNfc(invalid, unsupported = false)
    }
    for (unsupported in
        listOf(
            supplementary.repeat(64),
            "\uD800",
            "\uDC00",
            "\u0000",
            "\t",
            "\u007f",
            "\u00a0",
            "×",
            "÷",
            "ß",
            "\u0370",
        )) {
        beforeNfc(unsupported, unsupported = true)
    }
    val limit = "I".repeat(64)
    check(IssuerNameRules.directoryString(limit) { it } == "i".repeat(64))
    check(IssuerNameRules.directoryString(" ") { it } == "")
    check(IssuerNameRules.directoryString(" ".repeat(64)) { it } == "")
}

private fun checkIssuerText() {
    val raw = "  E\u0301  COLE  "
    var calls = 0
    val name =
        IssuerNameRules.directoryString(raw) {
            check(it == raw)
            calls++
            "  É  COLE  "
        }
    check(calls == 1 && name == "é cole")
    check(name == IssuerNameRules.directoryString("é cole") { it })
    check(IssuerNameRules.directoryString("ÀÖØÞàöøÿ!~") { it } == "àöøþàöøÿ!~")
    for (combining in listOf("\u0300", "\u036F")) {
        expectIssuerFailure(unsupported = true) {
            IssuerNameRules.directoryString(combining) {
                calls++
                it
            }
        }
    }
    check(calls == 3)
    val stop = CancellationException("Stop during issuer normalization")
    try {
        IssuerNameRules.directoryString("Issuer") { throw stop }
        error("Issuer cancellation ignored")
    } catch (failure: CancellationException) {
        check(failure === stop)
    }
}

private fun checkIssuerGroups() {
    val cn = "2.5.4.3"
    val org = "2.5.4.10"
    val country = IssuerRdn(listOf("2.5.4.6" to "br"))
    val entries = mutableListOf(cn to "one", cn to "two", cn to "one", org to "store")
    val group = IssuerRdn(entries)
    val reversed = IssuerRdn(entries.reversed())
    val differentCount = IssuerRdn(entries.drop(1))
    val differentValue = IssuerRdn(entries.drop(1) + (cn to "two"))
    val differentType = IssuerRdn(entries.drop(1) + (org to "one"))
    entries.clear()
    val name = listOf(country, group)
    check(IssuerNameRules.matches(name, listOf(country, reversed)))
    check(!IssuerNameRules.matches(name, listOf(country)))
    check(!IssuerNameRules.matches(name, listOf(group, country)))
    for (other in listOf(differentCount, differentValue, differentType)) {
        check(!IssuerNameRules.matches(name, listOf(country, other)))
    }
}

internal fun checkIssuerNames() {
    checkIssuerLabels()
    checkDirectoryLengths()
    checkIssuerText()
    checkIssuerGroups()
    println("Checked issuer syntax, normalized text and ordered name groups.")
}
