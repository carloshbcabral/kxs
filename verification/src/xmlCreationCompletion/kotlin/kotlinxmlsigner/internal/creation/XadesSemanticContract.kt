package kotlinxmlsigner.internal.creation

import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.mime.BoundedMimeDisposition
import kotlinxmlsigner.internal.mime.BoundedMimeLexical
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureBase64
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xades.PROFILE_NS
import kotlinxmlsigner.internal.xades.ProfileSemanticBinding
import kotlinxmlsigner.internal.xades.ProfileSemanticFailure
import kotlinxmlsigner.internal.xades.ProfileSemanticProperties
import kotlinxmlsigner.internal.xades.ProfileSemanticTree
import kotlinxmlsigner.internal.xades.XadesCreationElements
import kotlinxmlsigner.internal.xades.XadesUnsignedScope
import kotlinxmlsigner.internal.xades.checkDescription
import kotlinxmlsigner.internal.xml.XmlElement
import kotlinxmlsigner.internal.xml.XmlIdRegistration

private const val SYNTAX = "INVALID_BASE64"
private const val SPELLING_OR_LIMIT = "INVALID_BASE64_OR_BOUND"
private const val GRAMMAR = "PROPERTY_GRAMMAR"
private const val UNKNOWN = "PROPERTY_OUTSIDE_MINIMAL_CONTRACT"
private val rejected = XmlXadesProfileStatus.REJECTED
private val unsupported = XmlXadesProfileStatus.UNSUPPORTED

private fun requireFailure(status: XmlXadesProfileStatus, code: String, action: () -> Unit) {
    try {
        action()
        error("Expected $code")
    } catch (failure: ProfileSemanticFailure) {
        check(failure.status == status && failure.code == code) {
            "Expected $status/$code, received ${failure.status}/${failure.code}"
        }
        check(!failure.isCertificateMismatch)
    }
}

private fun parse(content: String): ProfileSemanticTree {
    val work = XmlSelectionWork(XmlReferenceLimits()) {}
    val snapshot =
        XmlSnapshot.prepare(
            xml = """<field xmlns="$PROFILE_NS">$content</field>""",
            idPolicy = XmlIdPolicy(listOf(XmlIdRegistration("", "Id"))),
            work = work,
        )
    return ProfileSemanticTree(SignatureTree(snapshot, work))
}

private fun binary(value: String, maximum: Int = 1): ByteArray {
    val tree = parse(value)
    return tree.binary(tree.core.snapshot.rootKey, maximum)
}

private fun binaryContract() {
    check(binary("", 0).isEmpty())
    check(binary(" \tTQ==\n ").contentEquals(byteArrayOf(77)))
    check(binary("T<?split x?>Q<!-- space -->==").contentEquals(byteArrayOf(77)))
    check(binary("TWE=", 2).decodeToString() == "Ma")
    check(binary("TWFu", 3).decodeToString() == "Man")
    for (invalid in
        listOf("A", "A===", "AA=", "A.AA", "AA=A", "TQ=\u00A0=", "AAA-", "AAA_", "AAAA%")) {
        requireFailure(rejected, SYNTAX) { binary(invalid) }
    }
    for (nonCanonical in listOf("TQ", "TWE", "TR==", "TWF=", "TWE=", "TWFu")) {
        requireFailure(rejected, SPELLING_OR_LIMIT) { binary(nonCanonical) }
    }
    requireFailure(rejected, GRAMMAR) { binary("     TQ==") }
    requireFailure(rejected, GRAMMAR) { binary("TQ<x/>==") }
    try {
        binary("", Int.MAX_VALUE)
        error("Text allowance overflowed")
    } catch (_: ArithmeticException) {
        // The lexical bound must fail before reading the element.
    }
    fun signatureFailure(value: String, text: Int, bytes: Int, expected: SignatureRejection) {
        try {
            SignatureBase64.decode(value, text, bytes) {}
            error("Signature accepted $value")
        } catch (failure: SignatureOperationException) {
            check(failure.reason == expected)
        }
    }
    for (value in listOf("AA=", "TQ", "TWE", "TR==", "TWF=", "AAAA%")) {
        signatureFailure(value, value.length, 0, SignatureRejection.MALFORMED_VALUE)
    }
    signatureFailure("TQ==", 3, 1, SignatureRejection.VALUE_LIMIT)
    signatureFailure("TQ==", 4, 0, SignatureRejection.VALUE_LIMIT)
    val stop = CancellationException("Stop during Base64 scan")
    var visits = 0
    try {
        SignatureBase64.decode("AAAA".repeat(512), 2048, 1536) {
            if (++visits == 3) throw stop
        }
        error("Cancellation ignored")
    } catch (failure: CancellationException) {
        check(failure === stop)
    }
}

private fun fieldContract() {
    val profile = XmlXadesProfile.BASELINE_B_B
    fun signature(fields: String, selected: XmlXadesProfile = profile, explicit: Boolean = false) {
        val tree = parse("<SignedSignatureProperties>$fields</SignedSignatureProperties>")
        ProfileSemanticProperties(tree)
            .signatureProperties(tree.core.snapshot.rootKey, selected, explicit)
    }
    val classic = XmlXadesProfile.CLASSIC_BES
    signature("<SignaturePolicyIdentifier/>", classic, explicit = true)
    requireFailure(unsupported, UNKNOWN) { signature("<SignaturePolicyIdentifier/>", classic) }
    requireFailure(unsupported, UNKNOWN) { signature("<SignaturePolicyIdentifier/>") }
    requireFailure(rejected, "PROPERTY_NAMESPACE") {
        signature("""<SigningTime xmlns="urn:other"/><Unknown/>""")
    }
    requireFailure(unsupported, UNKNOWN) {
        signature("""<Unknown/><SigningTime xmlns="urn:other"/>""")
    }
    requireFailure(rejected, "PROPERTY_CARDINALITY_OR_ORDER") {
        signature("<SigningTime/><SigningTime/>")
    }
    requireFailure(rejected, "BASELINE_DEPRECATED_PROPERTY") {
        signature("<Unknown/><SignerRole/>")
    }
    val missing = parse("")
    requireFailure(rejected, "MISSING_OR_DUPLICATE_SIGNEDSIGNATUREPROPERTIES") {
        missing.one(missing.core.snapshot.rootKey, "SignedSignatureProperties")
    }
    fun time(content: String) {
        val tree = parse("<SigningTime>$content</SigningTime>")
        ProfileSemanticProperties(tree).signingTime(tree.core.snapshot.rootKey, profile) { _, _ ->
            error("Invalid lexical input reached the calendar")
        }
    }
    requireFailure(rejected, "SIGNING_TIME_YEAR_ZERO") { time("0000-x") }
    requireFailure(unsupported, "SIGNING_TIME_LEXICAL_OUTSIDE_SUBSET") { time("2026-01-01") }
    val description = parse("x".repeat(1025))
    requireFailure(unsupported, "DESCRIPTION_LOCAL_LIMIT") {
        description.checkDescription(description.core.snapshot.rootKey)
    }
    val exact = parse("x".repeat(1024))
    exact.checkDescription(exact.core.snapshot.rootKey)
    val bad = BoundedMimeDisposition.XML_BOUNDARY_REJECTED
    for (s in listOf("\uD800", "\uDC00", "\uD800x", "\u0000")) {
        check(BoundedMimeLexical.classify("text/plain$s") == bad)
    }
    check(BoundedMimeLexical.classify("text/\uD83D\uDE00") != bad)
}

/** Check the same snapshot and engine reference instances used to issue the creation receipt. */
internal fun checkVerifiedProperties(
    profile: XmlXadesProfile,
    snapshot: XmlSnapshot,
    work: XmlSelectionWork,
    result: SignatureEngineResult,
    oversizedMime: Boolean,
    oversizedDescription: Boolean,
) {
    check(result.integrityState == SignatureCheckState.VALID)
    val tree = ProfileSemanticTree(SignatureTree(snapshot, work))
    val binding = ProfileSemanticBinding(tree)
    val parts = binding.locate(result, profile, XadesUnsignedScope.BASE_ONLY)
    check(parts.dataReference === result.references[0])
    check(parts.propertiesReference === result.references[1] && parts.unsigned == null)
    val fields = ProfileSemanticProperties(tree)
    val signed = fields.signatureProperties(parts.properties, profile, hasExplicitPolicy = false)
    checkVerifiedCertificate(tree, profile, signed, result.shape.signature)
    var calls = 0
    val time =
        fields.signingTime(signed, profile) { lexical, selected ->
            check(lexical == "2026-12-01T12:00:00Z" && selected == profile)
            calls++
        }
    check(calls == 1 && time == "2026-12-01T12:00:00Z")
    if (oversizedDescription) {
        requireFailure(unsupported, "DESCRIPTION_LOCAL_LIMIT") {
            fields.dataObjects(parts, profile)
        }
    } else if (oversizedMime) {
        requireFailure(rejected, GRAMMAR) { fields.dataObjects(parts, profile) }
    } else {
        fields.dataObjects(parts, profile)
    }
    fun mismatch(selection: XmlNodeSelection?, reason: String) {
        val check = parts.propertiesReference.copy(selection = selection)
        val altered = result.copy(references = listOf(parts.dataReference, check))
        requireFailure(rejected, reason) {
            binding.locate(altered, profile, XadesUnsignedScope.BASE_ONLY)
        }
    }
    mismatch(null, "PROPERTIES_SELECTION_MISSING")
    mismatch(parts.dataReference.selection, "PROPERTIES_SELECTION_OWNER_OR_TARGET")
    // A second view retains the exact keys but cannot supply the selection.
    val other = snapshot.unmetered
    check(other !== snapshot)
    val foreign =
        XmlNodeSelection.Builder(other, work)
            .includeSubtree(parts.properties)
            .build(parts.properties)
    check(foreign.targetKey == parts.properties)
    mismatch(foreign, "PROPERTIES_SELECTION_OWNER_OR_TARGET")
    val partial =
        XmlNodeSelection.Builder(snapshot, work)
            .includeElementShell(parts.properties)
            .build(parts.properties)
    mismatch(partial, "PROPERTIES_SUBSET_SELECTION")
}

internal fun checkSemanticFields() {
    binaryContract()
    fieldContract()
    checkCertificateFields()
    checkIssuerNames()
    checkPolicyUris()
    println("Checked scoped XAdES property grammar and binary limits.")
}

internal fun checkWrongTarget(
    profile: XmlXadesProfile,
    snapshot: XmlSnapshot,
    work: XmlSelectionWork,
    result: SignatureEngineResult,
) {
    check(result.integrityState == SignatureCheckState.VALID)
    val binding = ProfileSemanticBinding(ProfileSemanticTree(SignatureTree(snapshot, work)))
    requireFailure(rejected, "TARGET_OWNER_MISMATCH") {
        binding.locate(result, profile, XadesUnsignedScope.BASE_ONLY)
    }
}

internal fun withOversizedDescription(element: XmlElement): XmlElement {
    if (element.name.localName == "DataObjectFormat") {
        val description = XadesCreationElements.text("Description", "x".repeat(1025))
        return element.copy(children = listOf(description) + element.children)
    }
    return element.copy(
        children =
            element.children.map {
                if (it is XmlElement) withOversizedDescription(it) else it
            },
    )
}
