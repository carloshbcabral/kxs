package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureShape
import kotlinxmlsigner.internal.signature.SignatureShapeParser
import kotlinxmlsigner.internal.signature.SignatureTree

private const val DS = "http://www.w3.org/2000/09/xmldsig#"
private const val METHOD = "http://www.w3.org/2001/04/xmldsig-more#"
private const val C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
private const val SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
private const val DIGEST = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="

// Synthetic syntax only. Neither the digest nor the signature represents authentic data.
private fun document(
    method: String = "${METHOD}rsa-sha256",
    transforms: List<String> = emptyList(),
): String {
    val steps = transforms.joinToString("") { """<Transform Algorithm="$it"/>""" }
    val chain = if (steps.isEmpty()) "" else "<Transforms>$steps</Transforms>"
    return """
        <Signature xmlns="$DS">
          <SignedInfo>
            <CanonicalizationMethod Algorithm="$C14N"/>
            <SignatureMethod Algorithm="$method"/>
            <Reference URI="#order">
              $chain
              <DigestMethod Algorithm="$SHA256"/>
              <DigestValue>$DIGEST</DigestValue>
            </Reference>
          </SignedInfo>
          <SignatureValue>AQID</SignatureValue>
        </Signature>
    """
        .trimIndent()
}

private fun parse(
    xml: String,
    limits: SignatureOperationLimits = SignatureOperationLimits(),
    extended: Boolean = false,
): SignatureShape {
    val work = XmlSelectionWork(XmlReferenceLimits(), {}, null)
    val snapshot = XmlSnapshot.prepare(xml, work = work)
    val parser = SignatureShapeParser(SignatureTree(snapshot, work), limits)
    return parser.parse(snapshot.rootKey, allowExtendedTransforms = extended)
}

private fun expectFailure(
    expected: SignatureRejection,
    xml: String,
    limits: SignatureOperationLimits = SignatureOperationLimits(),
) {
    try {
        parse(xml, limits)
        error("Expected $expected")
    } catch (failure: SignatureOperationException) {
        check(failure.reason == expected) { "Expected $expected, received ${failure.reason}" }
    }
}

private fun checkDescriptors() {
    val methods =
        mapOf(
            "rsa-sha256" to SignatureMethod.RSA_SHA256,
            "ecdsa-sha256" to SignatureMethod.ECDSA_SHA256,
            "ecdsa-sha384" to SignatureMethod.ECDSA_SHA384,
            "ecdsa-sha512" to SignatureMethod.ECDSA_SHA512,
        )
    check(methods.values.toList() == SignatureMethod.entries)
    val steps = listOf("${DS}enveloped-signature", C14N)
    for ((suffix, expected) in methods) {
        val uri = METHOD + suffix
        val parsed = parse(document(uri, steps))
        check(parsed.method == expected && parsed.method.uri == uri)
        check(parsed.method.isEcdsa == suffix.startsWith("ecdsa-"))
        check(parsed.signatureValue.contentEquals(byteArrayOf(1, 2, 3)))
        check(parsed.canonicalization.uri == C14N)
        val ref = parsed.references.single()
        check(ref.uri == "#order" && ref.digestValue.contentEquals(ByteArray(32) { it.toByte() }))
        check(ref.transforms.map { it.algorithm } == steps)
        check(ref.transforms.last().canonicalization?.uri == C14N)
    }
}

private fun checkRejections() {
    val xml = document()
    val badMethod = xml.replace("rsa-sha256", "RSA-SHA256")
    val badDigest = xml.replace(SHA256, "urn:unknown")
    expectFailure(SignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM, badMethod)
    expectFailure(SignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM, document("SHA256withRSA"))
    expectFailure(
        SignatureRejection.UNSUPPORTED_PARAMETERS,
        xml.replace(
            """rsa-sha256"/>""",
            """rsa-sha256"><Extra/></SignatureMethod>""",
        ),
    )
    expectFailure(SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM, badDigest)
    expectFailure(SignatureRejection.DIGEST_ENCODING, xml.replace(DIGEST, "AQID"))
    expectFailure(SignatureRejection.SIGNATURE_ENCODING, badMethod.replace("AQID", "!"))
    expectFailure(
        SignatureRejection.UNSUPPORTED_CANONICALIZATION,
        badMethod.replace(C14N, "urn:unknown"),
    )
    expectFailure(
        SignatureRejection.UNSUPPORTED_SIGNATURE_ALGORITHM,
        badMethod.replace(SHA256, "urn:unknown"),
    )
    expectFailure(
        SignatureRejection.REFERENCE_COUNT_LIMIT,
        badDigest,
        SignatureOperationLimits(maxReferences = 0),
    )
    val unsupported = document(transforms = listOf("urn:unknown"))
    expectFailure(SignatureRejection.UNSUPPORTED_TRANSFORM, unsupported)
    expectFailure(SignatureRejection.DIGEST_ENCODING, unsupported.replace(DIGEST, "!"))
    expectFailure(
        SignatureRejection.TRANSFORM_COUNT_LIMIT,
        unsupported,
        SignatureOperationLimits(maxTransformsPerReference = 0),
    )
    val encoded = document(transforms = listOf("${DS}base64"))
    expectFailure(SignatureRejection.UNSUPPORTED_TRANSFORM, encoded)
    check(
        parse(encoded, extended = true).references.single().transforms.single().algorithm ==
            "${DS}base64",
    )
}

public fun main() {
    checkDescriptors()
    checkRejections()
    println("Checked XML signature descriptors, transform admission and rejection order.")
}
