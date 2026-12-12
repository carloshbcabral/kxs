package kotlinxmlsigner.internal.crypto

import at.asitplus.awesn1.Asn1BitString
import at.asitplus.awesn1.Asn1Element
import at.asitplus.awesn1.Asn1Sequence
import at.asitplus.awesn1.ObjectIdentifier
import at.asitplus.awesn1.encoding.Asn1
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRejection

internal class DerKeyBoundaryTest {
    private val rsa = RsaFields()
    private val method = SignatureMethod.RSA_SHA256
    private val algorithm = Asn1Sequence(listOf(rsa.oid, rsa.nil))
    private val provider = KeyRecorder()
    private val input = byteArrayOf(1)
    private val wire = ByteArray(rsa.width) { 1 }
    private val crypto = DerSignatureCrypto(primitives = provider) {}
    private val malformed = SignatureRejection.KEY_UNUSABLE

    @Test
    fun rejectsIncompleteEnvelopes() {
        for (sample in invalidEncodings(rsa.spki())) {
            reject(malformed) { verify(sample) }
        }
        for (sample in invalidEncodings(rsa.pkcs8())) {
            reject(malformed) { sign(sample) }
        }
        val wrongVersion = privateInfo(version = 1, embedded = Asn1Sequence(rsa.fields).derEncoded)
        reject(malformed) { sign(wrongVersion) }
        val attributes = Asn1.ExplicitlyTagged(0uL) { +Asn1.Int(0) }
        val extra =
            Asn1Sequence(
                listOf(
                    Asn1.Int(0),
                    algorithm,
                    Asn1.OctetString(Asn1Sequence(rsa.fields).derEncoded),
                    attributes,
                ),
            )
        reject(malformed) { sign(extra.derEncoded) }
        assertNoProvider()
    }

    @Test
    fun checksEncapsulatedDer() {
        val public = Asn1Sequence(listOf(rsa.modulus(), rsa.exponent)).derEncoded
        for (embedded in invalidEncodings(public)) {
            val bits = Asn1BitString(embedded).encodeToTlv()
            val key = Asn1Sequence(listOf(algorithm, bits)).derEncoded
            reject(malformed) { verify(key) }
        }
        for (embedded in invalidEncodings(Asn1Sequence(rsa.fields).derEncoded)) {
            reject(malformed) { sign(privateInfo(version = 0, embedded = embedded)) }
        }
        assertNoProvider()
    }

    @Test
    fun rejectsIncompatibleAlgorithms() {
        val unknown = ObjectIdentifier("1.2.3.4").encodeToTlv()
        val unsupported = Asn1Sequence(listOf(unknown, rsa.nil))
        reject(SignatureRejection.KEY_TYPE) { verify(rsa.spki(algorithm = unsupported)) }
        reject(SignatureRejection.KEY_TYPE) { sign(rsa.pkcs8(algorithm = unsupported)) }
        reject(SignatureRejection.KEY_TYPE) {
            crypto.verify(
                key = rsa.spki(),
                signedInfo = input,
                signatureValue = wire,
                method = SignatureMethod.ECDSA_SHA384,
            )
        }
        assertNoProvider()
    }

    @Test
    fun enforcesTreeBudgets() {
        val maximumNodes = 64
        val maximumDepth = 40
        val reader = KeyDer {}
        val siblings = List(maximumNodes - 1) { Asn1.Int(1) }
        reader.sequence(
            input = Asn1Sequence(siblings).derEncoded,
            fieldCount = siblings.size..siblings.size,
        )
        val extra = Asn1Sequence(siblings + Asn1.Int(1)).derEncoded
        reject(malformed) {
            reader.sequence(input = extra, fieldCount = maximumNodes..maximumNodes)
        }
        reader.sequence(input = nested(maximumDepth), fieldCount = 1..1)
        reject(malformed) { reader.sequence(input = nested(maximumDepth + 1), fieldCount = 1..1) }
        reject(malformed) { sign(privateInfo(version = 0, embedded = nested(maximumDepth))) }
        assertNoProvider()
    }

    @Test
    fun stopsBeforeProvider() {
        val spkiLimit = 2048
        val pkcs8Limit = 10_240
        var checkpoints = 0
        val limits = SignatureOperationLimits(maxSignedInfoBytes = 1, maxSignatureBytes = rsa.width)
        val checked = DerSignatureCrypto(primitives = provider, limits = limits) { checkpoints++ }
        reject(malformed) {
            checked.verify(
                key = ByteArray(spkiLimit + 1),
                signedInfo = input,
                signatureValue = wire,
                method = method,
            )
        }
        reject(malformed) {
            checked.sign(
                pkcs8 = ByteArray(pkcs8Limit + 1),
                spki = rsa.spki(),
                signedInfo = input,
                method = method,
            )
        }
        reject(SignatureRejection.SIGNED_INFO_LIMIT) {
            checked.verify(
                key = rsa.spki(),
                signedInfo = input + input,
                signatureValue = wire,
                method = method,
            )
        }
        reject(SignatureRejection.VALUE_LIMIT) {
            checked.verify(
                key = rsa.spki(),
                signedInfo = input,
                signatureValue = wire + input,
                method = method,
            )
        }
        assertEquals(expected = 0, actual = checkpoints)
        assertNoProvider()
    }

    private fun privateInfo(version: Int, embedded: ByteArray): ByteArray =
        Asn1Sequence(listOf(Asn1.Int(version), algorithm, Asn1.OctetString(embedded))).derEncoded

    private fun sign(bytes: ByteArray): ByteArray =
        crypto.sign(pkcs8 = bytes, spki = rsa.spki(), signedInfo = input, method = method)

    private fun verify(bytes: ByteArray): Boolean =
        crypto.verify(key = bytes, signedInfo = input, signatureValue = wire, method = method)

    private fun assertNoProvider() {
        assertEquals(expected = 0, actual = provider.signed)
        assertEquals(expected = 0, actual = provider.verified)
    }
}

internal class DerKeyOwnershipTest {
    private val rsa = RsaFields()
    private val method = SignatureMethod.RSA_SHA256
    private val input = byteArrayOf(1)
    private val wire = ByteArray(rsa.width) { 1 }
    private val provider = KeyRecorder()
    private val crypto = DerSignatureCrypto(primitives = provider) {}

    @Test
    fun snapshotsReferences() {
        val original = byteArrayOf(1)
        val reference = crypto.digest(original)
        val expected = reference.copyOf()
        val data = original.copyOf()
        val checked = DerSignatureCrypto {
            data.fill(0)
            expected.fill(0)
        }
        assertFalse(checked.matchesDigest(canonicalBytes = data, expected = expected + 0))
        assertTrue(checked.matchesDigest(canonicalBytes = data, expected = expected))
        original.copyInto(data)
        assertContentEquals(expected = reference, actual = checked.digest(data))
        val limits = SignatureOperationLimits(maxCanonicalBytes = 0)
        val bounded = DerSignatureCrypto(limits = limits) { error("Input exceeds limit.") }
        reject(SignatureRejection.CANONICAL_BYTES_LIMIT) { bounded.digest(original) }
        reject(SignatureRejection.CANONICAL_BYTES_LIMIT) {
            bounded.matchesDigest(canonicalBytes = original, expected = reference)
        }
    }

    @Test
    fun checksWidthBeforeSigning() {
        val limits = SignatureOperationLimits(maxSignatureBytes = rsa.width - 1)
        val bounded = DerSignatureCrypto(primitives = provider, limits = limits) {}
        reject(SignatureRejection.VALUE_LIMIT) {
            bounded.sign(
                pkcs8 = rsa.pkcs8(),
                spki = rsa.spki(),
                signedInfo = input,
                method = method,
            )
        }
        assertEquals(expected = 0, actual = provider.signed)
        assertEquals(expected = 0, actual = provider.verified)
    }

    @Test
    fun verifiesOwnedSnapshots() {
        val public = rsa.spki()
        val value = wire.copyOf()
        val message = input.copyOf()
        val checked =
            DerSignatureCrypto(primitives = provider) {
                public.fill(0)
                message.fill(0)
                value.fill(0)
            }
        assertTrue(
            checked.verify(
                key = public,
                signedInfo = message,
                signatureValue = value,
                method = method,
            ),
        )
        assertTrue(rsa.spki().contentEquals(provider.key))
        assertContentEquals(expected = input, actual = provider.message)
        assertContentEquals(expected = wire, actual = provider.signature)
    }

    @Test
    fun clearsAfterSigning() {
        val pkcs8 = rsa.pkcs8()
        val expected = pkcs8.copyOf()
        val public = rsa.spki()
        provider.onSign = { key -> assertTrue(expected.contentEquals(key)) }
        val checked =
            DerSignatureCrypto(primitives = provider) {
                pkcs8.fill(0)
                public.fill(0)
            }
        checked.sign(pkcs8 = pkcs8, spki = public, signedInfo = input, method = method)
        assertTrue(provider.privateInput?.all { it == 0.toByte() } == true)
        assertTrue(rsa.spki().contentEquals(provider.key))
        assertEquals(expected = 1, actual = provider.signed)
        assertEquals(expected = 1, actual = provider.verified)
    }

    @Test
    fun clearsOnCancellation() {
        val cancelled = CancellationException()
        val pkcs8 = rsa.pkcs8()
        provider.onSign = { throw cancelled }
        val failure = assertFailsWith<CancellationException> { sign(pkcs8) }
        assertSame(expected = cancelled, actual = failure)
        assertTrue(provider.privateInput?.all { it == 0.toByte() } == true)
        assertTrue(rsa.pkcs8().contentEquals(pkcs8))
        assertEquals(expected = 0, actual = provider.verified)
    }

    @Test
    fun rejectsBadProviderOutput() {
        provider.isValid = false
        reject(SignatureRejection.SIGNING_CERTIFICATE_MISMATCH) { sign(rsa.pkcs8()) }
        provider.response = byteArrayOf()
        reject(SignatureRejection.SIGNATURE_PROCESSING_FAILURE) { sign(rsa.pkcs8()) }
        assertEquals(expected = 1, actual = provider.verified)
        assertTrue(provider.privateInput?.all { it == 0.toByte() } == true)
    }

    private fun sign(bytes: ByteArray): ByteArray =
        crypto.sign(pkcs8 = bytes, spki = rsa.spki(), signedInfo = input, method = method)
}

private fun reject(reason: SignatureRejection, block: () -> Unit) {
    val failure = assertFailsWith<SignatureOperationException> { block() }
    assertEquals(expected = reason, actual = failure.reason)
    assertNull(failure.cause)
}

private class KeyRecorder : SignaturePrimitives {
    var onSign: (ByteArray) -> Unit = {}
    var signed = 0
    var verified = 0
    var response = ByteArray(RsaFields().width) { 1 }
    var isValid = true
    var privateInput: ByteArray? = null
    var key: ByteArray? = null
    var message: ByteArray? = null
    var signature: ByteArray? = null

    override fun sign(
        scheme: SignatureScheme,
        pkcs8: ByteArray,
        input: ByteArray,
        checkpoint: () -> Unit,
    ): ByteArray {
        signed++
        privateInput = pkcs8
        onSign(pkcs8)
        return response
    }

    override fun verify(
        scheme: SignatureScheme,
        spki: ByteArray,
        input: ByteArray,
        signature: ByteArray,
        checkpoint: () -> Unit,
    ): Boolean {
        verified++
        key = spki
        message = input
        this.signature = signature
        return isValid
    }
}

private fun invalidEncodings(bytes: ByteArray): List<ByteArray> {
    // All four RSA structures in this fixture have a two-octet long-form length.
    val minimal = 0x82.toByte()
    val longer = 0x83.toByte()
    val indefinite = 0x80.toByte()
    assertEquals(expected = minimal, actual = bytes[1])
    return listOf(
        byteArrayOf(),
        bytes + byteArrayOf(0),
        bytes.copyOf(bytes.lastIndex),
        byteArrayOf(bytes.first(), longer, 0) +
            bytes.copyOfRange(fromIndex = 2, toIndex = bytes.size),
        byteArrayOf(bytes.first(), indefinite) +
            bytes.copyOfRange(fromIndex = 4, toIndex = bytes.size) +
            byteArrayOf(0, 0),
    )
}

private fun nested(depth: Int): ByteArray {
    var node: Asn1Element = Asn1.Int(1)
    repeat(depth - 1) { node = Asn1Sequence(listOf(node)) }
    return node.derEncoded
}
