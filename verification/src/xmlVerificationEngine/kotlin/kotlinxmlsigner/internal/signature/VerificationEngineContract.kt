package kotlinxmlsigner.internal.signature

import kotlin.coroutines.cancellation.CancellationException
import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.c14n.CanonicalProjectionLimits
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlIdRegistration

private const val DS = "http://www.w3.org/2000/09/xmldsig#"
private const val HASH = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
private const val BODY =
    """<CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"></CanonicalizationMethod><SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod><Reference URI="#data"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></DigestMethod><DigestValue>$HASH</DigestValue></Reference>"""
private const val INFO = """<SignedInfo xmlns="$DS">$BODY</SignedInfo>"""
private const val OBJECT = """<Object xmlns="$DS" Id="data">sample</Object>"""
private const val SOURCE =
    """<Signature xmlns="$DS"><SignedInfo>$BODY</SignedInfo><SignatureValue>AQID</SignatureValue><Object Id="data">sample</Object></Signature>"""

private enum class Token {
    RIGHT,
    WRONG,
    TYPE,
    SIZE,
    WIDTH,
    FAULT,
}

private class Probe(
    val mismatch: Boolean = false,
    val cancel: CancellationException? = null,
    short: Boolean = false,
    val faultReason: SignatureRejection = SignatureRejection.PROVIDER_FAILURE,
) : VerificationOperations<Token> {
    val trace = mutableListOf<String>()
    private val work =
        XmlSelectionWork(XmlReferenceLimits()) {
            if (cancel != null && trace.lastOrNull() == "RIGHT") throw cancel
        }
    private val policy = XmlIdPolicy(listOf(XmlIdRegistration("", "Id")))
    private val snapshot = XmlSnapshot.prepare(SOURCE, idPolicy = policy, work = work)
    private val info = INFO.encodeToByteArray()
    private val payload = OBJECT.encodeToByteArray()
    private val limits =
        SignatureOperationLimits(
            maxSignedInfoBytes = info.size - if (short) 1 else 0,
            maxCanonicalBytes = info.size + payload.size,
        )
    private val engine =
        SignatureVerificationEngine(SignatureTree(snapshot, work), limits, Int.MAX_VALUE, this)
    private var first: ByteArray? = null

    override fun verify(
        key: Token,
        signedInfo: ByteArray,
        signatureValue: ByteArray,
        method: SignatureMethod,
    ): Boolean {
        trace.add(key.name)
        check(
            method == SignatureMethod.RSA_SHA256 &&
                signatureValue.contentEquals(byteArrayOf(1, 2, 3)),
        )
        check(signedInfo.contentEquals(info))
        check(first == null || first === signedInfo)
        first = signedInfo
        return when (key) {
            Token.RIGHT -> true
            Token.WRONG -> false
            Token.TYPE -> rejectSignature(SignatureRejection.KEY_TYPE)
            Token.SIZE -> rejectSignature(SignatureRejection.KEY_SIZE)
            Token.WIDTH -> rejectSignature(SignatureRejection.SIGNATURE_WIDTH)
            Token.FAULT -> rejectSignature(faultReason)
        }
    }

    override fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean {
        trace.add("digest")
        check(payload.contentEquals(canonicalBytes))
        check(expected.contentEquals(ByteArray(32) { it.toByte() }))
        return !mismatch
    }

    fun valueOnly(): Boolean {
        val tree = SignatureTree(snapshot, work)
        val shape = SignatureShapeParser(tree, limits).parse(snapshot.rootKey)
        return SignatureValueVerification(tree, this)
            .verify(shape, Token.RIGHT, engine.canonicalWork())
    }

    fun single(key: Token = Token.RIGHT): SignatureEngineResult =
        engine.verify(snapshot.rootKey, key)

    fun select(vararg keys: Token, reject: Boolean = false): SignatureProfileVerification =
        engine.verifyProfile(snapshot.rootKey, keys.toList()) {
            trace.add("shape")
            if (reject) rejectSignature(SignatureRejection.STRUCTURE)
        }
}

private fun rejected(reason: SignatureRejection, action: () -> Unit) {
    try {
        action()
        error("Expected $reason")
    } catch (failure: SignatureOperationException) {
        check(failure.reason == reason)
    }
}

private fun graphProjection() {
    val child = BODY.substring(BODY.indexOf("<Reference"))
    val edge = child.replace("#data", "#graph")
    val declaration = """<Manifest Id="graph">$child</Manifest>"""
    val source =
        SOURCE.replace("</SignedInfo>", "$edge</SignedInfo>")
            .replace("</Signature>", "<Object>$declaration</Object></Signature>")
    val work = XmlSelectionWork(XmlReferenceLimits()) {}
    val policy = XmlIdPolicy(listOf(XmlIdRegistration("", "Id")))
    val snapshot = XmlSnapshot.prepare(source, idPolicy = policy, work = work)
    val target = checkNotNull(snapshot.findId("data"))
    val sequence =
        listOf(OBJECT, declaration.replace("<Manifest ", """<Manifest xmlns="$DS" """), OBJECT)
    var calls = 0
    var signatures = 0
    val crypto =
        object : VerificationOperations<Token> {
            override fun verify(
                key: Token,
                signedInfo: ByteArray,
                signatureValue: ByteArray,
                method: SignatureMethod,
            ): Boolean {
                check(key == Token.RIGHT && signatures++ == 0 && calls == 0)
                check(
                    signedInfo.decodeToString() ==
                        INFO.replace("</SignedInfo>", "$edge</SignedInfo>"),
                )
                check(
                    method == SignatureMethod.RSA_SHA256 &&
                        signatureValue.contentEquals(byteArrayOf(1, 2, 3)),
                )
                return true
            }

            override fun matchesDigest(canonicalBytes: ByteArray, expected: ByteArray): Boolean {
                check(signatures == 1 && expected.contentEquals(ByteArray(32) { it.toByte() }))
                check(canonicalBytes.decodeToString() == sequence[calls++])
                return true
            }
        }
    val engine =
        SignatureVerificationEngine(
            SignatureTree(snapshot, work),
            SignatureOperationLimits(),
            Int.MAX_VALUE,
            crypto,
            manifestLimits = XmlSignatureManifestLimits(maxDepth = 1, maxReferences = 1),
        )
    val verified =
        engine.verifyProjectedProfile(snapshot.rootKey, listOf(Token.RIGHT)) {
            check(signatures == 0 && calls == 0)
            mapOf(
                0 to
                    SignatureProjectionRequest(
                        target,
                        0,
                        CanonicalProjectionBudget(CanonicalProjectionLimits()) {},
                    ),
            )
        }
    check(verified.signatureKeyIndex == 0 && calls == 3 && signatures == 1)
    val result = verified.result
    check(result.integrityState == SignatureCheckState.VALID && result.references.size == 2)
    check(checkNotNull(result.references.first().projection).hasNode(target))
    check(result.references.last().projection == null)
    val graph = checkNotNull(result.manifest)
    check(
        graph.directIndexes == listOf(1) &&
            graph.stop == null &&
            graph.state == SignatureCheckState.VALID,
    )
    val item = graph.references.single()
    check(
        item.path == listOf(1, 0) && item.uri == "#data" && item.state == SignatureCheckState.VALID,
    )
}

public fun main() {
    val valid = Probe()
    check(valid.single().integrityState == SignatureCheckState.VALID)
    check(valid.trace == listOf("RIGHT", "digest"))
    val invalid = Probe()
    val bad = invalid.single(Token.WRONG)
    check(
        bad.signatureState == SignatureCheckState.INVALID &&
            bad.references.single().state == SignatureCheckState.NOT_EVALUATED,
    )
    check(invalid.trace == listOf("WRONG"))
    val mismatch = Probe(mismatch = true)
    val failed = mismatch.single()
    check(
        failed.signatureState == SignatureCheckState.VALID &&
            failed.references.single().state == SignatureCheckState.INVALID,
    )
    check(mismatch.trace == listOf("RIGHT", "digest"))
    val multiple = Probe()
    val selected =
        multiple.select(Token.TYPE, Token.SIZE, Token.WIDTH, Token.WRONG, Token.RIGHT, Token.FAULT)
    check(
        selected.signatureKeyIndex == 4 &&
            selected.result.integrityState == SignatureCheckState.VALID,
    )
    check(multiple.trace == listOf("shape", "TYPE", "SIZE", "WIDTH", "WRONG", "RIGHT", "digest"))
    val exhausted = Probe()
    val none = exhausted.select(Token.WRONG, Token.TYPE)
    check(
        none.signatureKeyIndex == null && none.result.signatureState == SignatureCheckState.INVALID,
    )
    check(exhausted.trace == listOf("shape", "WRONG", "TYPE"))
    val fault = Probe()
    rejected(SignatureRejection.PROVIDER_FAILURE) { fault.select(Token.FAULT, Token.RIGHT) }
    check(fault.trace == listOf("shape", "FAULT"))
    val shape = Probe()
    rejected(SignatureRejection.STRUCTURE) { shape.select(Token.RIGHT, reject = true) }
    check(shape.trace == listOf("shape"))
    val signal = CancellationException("Stop immediately after verification")
    val cancel = Probe(cancel = signal)
    try {
        cancel.single()
        error("Cancellation lost")
    } catch (failure: CancellationException) {
        check(failure === signal && cancel.trace == listOf("RIGHT"))
    }
    val limited = Probe(short = true)
    rejected(SignatureRejection.SIGNED_INFO_LIMIT) { limited.single() }
    check(limited.trace.isEmpty())
    val immediate = Probe(cancel = signal)
    try {
        immediate.valueOnly()
        error("Cancellation deferred past value verification")
    } catch (failure: CancellationException) {
        check(failure === signal && immediate.trace == listOf("RIGHT"))
    }
    for (reason in SignatureRejection.entries) {
        val probe = Probe(faultReason = reason)
        when (reason) {
            SignatureRejection.KEY_TYPE,
            SignatureRejection.KEY_SIZE,
            SignatureRejection.SIGNATURE_WIDTH -> {
                val result = probe.select(Token.FAULT, Token.RIGHT)
                check(
                    result.signatureKeyIndex == 1 &&
                        result.result.integrityState == SignatureCheckState.VALID,
                )
                check(probe.trace == listOf("shape", "FAULT", "RIGHT", "digest"))
            }
            else -> {
                rejected(reason) { probe.select(Token.FAULT, Token.RIGHT) }
                check(probe.trace == listOf("shape", "FAULT"))
            }
        }
    }
    graphProjection()
    println(
        "Checked signature order, key selection, cancellation and Manifest projections with synthetic tokens.",
    )
}
