package kotlinxmlsigner.internal.signature

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot

private const val METHOD = """<SignatureMethod Algorithm="${SignatureAlgorithms.ECDSA_SHA256}"/>"""
private const val CANONICAL =
    """<CanonicalizationMethod Algorithm="${SignatureAlgorithms.EXCLUSIVE}"/>"""
private const val DIGEST = """<DigestMethod Algorithm="${SignatureAlgorithms.SHA256}"/>"""
private const val VALUE = "<DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</DigestValue>"
private const val REFERENCE = """<Reference URI="#p">$DIGEST$VALUE</Reference>"""
private const val SIGNED = "<SignedInfo>$CANONICAL$METHOD$REFERENCE</SignedInfo>"
private const val SIGNATURE_VALUE = "<SignatureValue>AQ==</SignatureValue>"
private const val CHILDREN = SIGNED + SIGNATURE_VALUE

/** Structural grammar only. These examples never enter a cryptographic operation. */
internal class SignatureShapeBoundaryTest {
    @Test
    fun requireSignedInfoAndReference() {
        val shape = parse(CHILDREN)
        assertEquals(expected = SignatureMethod.ECDSA_SHA256, actual = shape.method)
        assertEquals(expected = "#p", actual = shape.references.single().uri)
        assertEquals(expected = 1.toByte(), actual = shape.signatureValue.single())
        reject(SIGNED)
        reject(CHILDREN.replace(oldValue = REFERENCE, newValue = ""))
        reject(CHILDREN.replace(oldValue = REFERENCE, newValue = """<Reference URI="#p"/>"""))
        reject(CHILDREN.replace(oldValue = DIGEST, newValue = ""))
    }

    @Test
    fun limitKeyInfoAndCheckOrder() {
        val allowed = parse("$CHILDREN<KeyInfo/><Object/><Object/>")
        assertEquals(expected = 1, actual = allowed.references.size)
        reject("$CHILDREN<KeyInfo/><KeyInfo/>")
        reject("$CHILDREN<Object/><KeyInfo/>")
        reject("""$CHILDREN<KeyInfo xmlns="urn:another"/>""")
    }

    @Test
    fun checkAlgorithmAndParameters() {
        reject(CHILDREN.replace(oldValue = METHOD, newValue = "<SignatureMethod/>"))
        reject(CHILDREN.replace(oldValue = DIGEST, newValue = "<DigestMethod/>"))
        val signatureParameter =
            METHOD.replace(oldValue = "/>", newValue = "><Param/></SignatureMethod>")
        val digestParameter = DIGEST.replace(oldValue = "/>", newValue = "><Param/></DigestMethod>")
        reject(
            CHILDREN.replace(oldValue = METHOD, newValue = signatureParameter),
            SignatureRejection.UNSUPPORTED_PARAMETERS,
        )
        reject(
            CHILDREN.replace(oldValue = DIGEST, newValue = digestParameter),
            SignatureRejection.UNSUPPORTED_PARAMETERS,
        )
    }

    @Test
    fun separateEncodingAndBounds() {
        reject(
            CHILDREN.replace(oldValue = "AQ==", newValue = "?"),
            SignatureRejection.SIGNATURE_ENCODING,
        )
        for (digest in listOf("?", "AQ==", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")) {
            reject(
                CHILDREN.replace(oldValue = VALUE, newValue = "<DigestValue>$digest</DigestValue>"),
                SignatureRejection.DIGEST_ENCODING,
            )
        }
        val limits = SignatureOperationLimits(maxSignatureLexicalCharacters = 2)
        val failure = assertFailsWith<SignatureOperationException> { parse(CHILDREN, limits) }
        assertEquals(expected = SignatureRejection.VALUE_LIMIT, actual = failure.reason)
    }

    private fun parse(
        body: String,
        limits: SignatureOperationLimits = SignatureOperationLimits(),
    ): SignatureShape {
        val xml = """<Signature xmlns="${SignatureAlgorithms.NAMESPACE}">$body</Signature>"""
        val work = XmlSelectionWork(XmlReferenceLimits()) {}
        val snapshot = XmlSnapshot.prepare(xml = xml, work = work)
        return SignatureShapeParser(SignatureTree(snapshot, work), limits).parse(snapshot.rootKey)
    }

    private fun reject(body: String, reason: SignatureRejection = SignatureRejection.STRUCTURE) {
        val failure = assertFailsWith<SignatureOperationException> { parse(body) }
        assertEquals(expected = reason, actual = failure.reason, message = body)
    }
}
