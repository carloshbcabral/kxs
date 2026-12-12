package kotlinxmlsigner.verification.manifest

import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.XmlSignatureManifestRejection
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.ReferenceDigestMatcher
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureManifestResult
import kotlinxmlsigner.internal.signature.SignatureManifestStop
import kotlinxmlsigner.internal.signature.SignatureManifestVerification
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureReferenceValidator
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureShapeParser
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xml.XmlIdRegistration

private const val DS = "http://www.w3.org/2000/09/xmldsig#"
private const val HASH = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

private const val C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
private const val EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#"

private fun ref(target: String, transforms: String = ""): String =
    """<Reference URI="#$target">$transforms<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>$HASH</DigestValue></Reference>"""

private fun manifest(name: String, children: String): String =
    """<Manifest Id="$name">$children</Manifest>"""

// Synthetic digest decisions isolate traversal from authentication.
private fun walk(
    children: String,
    extra: String = "",
    depth: Int = 8,
    count: Int = 128,
    rejectAt: Int = 0,
    invalidSignature: Boolean = false,
    cancel: CancellationException? = null,
    nested: Boolean = false,
): SignatureManifestResult {
    val first = manifest("a", children)
    val root = if (nested) "<wrapper>$first</wrapper>" else first
    val source =
        """
        <Signature xmlns="$DS">
          <SignedInfo>
            <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
            <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
            ${ref("a")}
          </SignedInfo>
          <SignatureValue>AQID</SignatureValue>
          <Object>$root$extra<data Id="payload">42</data></Object>
        </Signature>
    """
            .trimIndent()
    var calls = 0
    val work =
        XmlSelectionWork(XmlReferenceLimits()) {
            if (cancel != null && calls == 2) throw cancel
        }
    val policy = XmlIdPolicy(listOf(XmlIdRegistration("", "Id")))
    val snapshot = XmlSnapshot.prepare(source, idPolicy = policy, work = work)
    val tree = SignatureTree(snapshot, work)
    val limits = SignatureOperationLimits()
    val shape =
        SignatureShapeParser(tree, limits)
            .parse(snapshot.rootKey, allowExtendedTransforms = false, allowManifest = true)
    val matcher = ReferenceDigestMatcher { bytes, expected ->
        check(bytes.isNotEmpty() && expected.contentEquals(ByteArray(32) { it.toByte() }))
        calls++
        calls != rejectAt
    }
    val validator =
        SignatureReferenceValidator(
            tree,
            SignatureCanonicalWork(limits, Int.MAX_VALUE, work),
            matcher,
            isManifestAllowed = true,
        )
    val direct = validator.check(shape.references.single())
    check(direct.state == SignatureCheckState.VALID && calls == 1)
    val state = if (invalidSignature) SignatureCheckState.INVALID else SignatureCheckState.VALID
    val engine = SignatureEngineResult(shape, state, listOf(direct))
    val verifier =
        SignatureManifestVerification(
            tree,
            limits,
            XmlSignatureManifestLimits(depth, count),
            validator,
            false,
        )
    val result = verifier.verify(engine)
    check(result.directIndexes == if (invalidSignature) emptyList() else listOf(0))
    check(calls == 1 + result.references.size)
    return result
}

private fun stop(
    result: SignatureManifestResult,
    rejection: XmlSignatureManifestRejection,
    vararg path: Int,
) {
    check(result.state == SignatureCheckState.NOT_EVALUATED)
    check(result.stop == SignatureManifestStop(path.toList(), rejection = rejection))
}

private fun checkChildFailure(child: String, expected: SignatureFailure) {
    val leaf = ref("payload")
    val result = walk(ref("b"), manifest("b", leaf + child + leaf))
    check(result.state == SignatureCheckState.NOT_EVALUATED)
    check(result.stop == SignatureManifestStop(listOf(0, 0, 1), failure = expected))
    check(result.references.map { it.path } == listOf(listOf(0, 0), listOf(0, 0, 0)))
    check(result.references.map { it.uri } == listOf("#b", "#payload"))
    check(result.references.all { it.state == SignatureCheckState.VALID && it.failure == null })
}

private fun checkChildParsing(leaf: String) {
    checkChildFailure(
        leaf.replace("#sha256", "#unknown"),
        SignatureFailure.Shape(SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM),
    )
    checkChildFailure(
        leaf.replace(" URI=\"#payload\"", ""),
        SignatureFailure.Reference(XmlReferenceRejection.MISSING_REFERENCE_CONTEXT),
    )
    checkChildFailure(
        leaf.replace(HASH, "!" + HASH.drop(1)),
        SignatureFailure.Shape(SignatureRejection.DIGEST_ENCODING),
    )
    checkChildFailure(
        leaf.replace(HASH, "AA=="),
        SignatureFailure.Shape(SignatureRejection.DIGEST_ENCODING),
    )
}

private fun checkTransforms(second: String) {
    fun transformed(algorithm: String): SignatureManifestResult {
        val steps = """<Transforms><Transform Algorithm="$algorithm"/></Transforms>"""
        return walk(ref("b", steps), second)
    }
    val inclusive = transformed(C14N)
    check(inclusive.state == SignatureCheckState.VALID && inclusive.stop == null)
    check(inclusive.references.map { it.path } == listOf(listOf(0, 0), listOf(0, 0, 0)))
    val exclusive = transformed(EXCLUSIVE)
    stop(exclusive, XmlSignatureManifestRejection.TRANSFORM, 0, 0)
    check(exclusive.references.single().state == SignatureCheckState.VALID)
}

public fun main() {
    val leaf = ref("payload")
    val second = manifest("b", leaf)
    val repeated = ref("b").repeat(2)
    val valid = walk(repeated, second, depth = 2, count = 4)
    check(valid.state == SignatureCheckState.VALID && valid.stop == null)
    check(
        valid.references.map { it.path } ==
            listOf(listOf(0, 0), listOf(0, 0, 0), listOf(0, 1), listOf(0, 1, 0)),
    )
    check(valid.references.map { it.uri } == listOf("#b", "#payload", "#b", "#payload"))
    check(valid.references.all { it.state == SignatureCheckState.VALID && it.failure == null })
    val limited = walk(repeated, second, count = 3)
    check(limited.references == valid.references.take(3))
    stop(
        limited,
        XmlSignatureManifestRejection.REFERENCE_COUNT_LIMIT,
        0,
        1,
        0,
    )
    stop(walk(ref("a")), XmlSignatureManifestRejection.CYCLE, 0, 0)
    stop(walk(ref("a"), depth = 1), XmlSignatureManifestRejection.DEPTH_LIMIT, 0, 0)
    stop(walk(""), XmlSignatureManifestRejection.EMPTY, 0)
    stop(walk(leaf, nested = true), XmlSignatureManifestRejection.TARGET, 0)
    val mismatch = walk(repeated, second, rejectAt = 2)
    check(mismatch.state == SignatureCheckState.INVALID && mismatch.stop == null)
    check(
        mismatch.references.single() ==
            valid.references.first().copy(state = SignatureCheckState.INVALID),
    )
    val skipped = walk(leaf, invalidSignature = true)
    check(
        skipped.state == SignatureCheckState.NOT_EVALUATED &&
            skipped.references.isEmpty() &&
            skipped.stop == null,
    )
    val cancel = CancellationException("Stop in child digest")
    try {
        walk(leaf, cancel = cancel)
        error("Cancellation lost")
    } catch (failure: CancellationException) {
        check(failure === cancel)
    }
    checkChildParsing(leaf)
    checkTransforms(second)
    println("Checked Manifest traversal, ownership, transforms and typed child failures.")
}
