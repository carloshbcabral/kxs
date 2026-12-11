package kotlinxmlsigner.privatefixtures.ecengine

import java.security.InvalidKeyException
import java.security.KeyPair
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.util.concurrent.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinxmlsigner.XmlEnvelopedSignatureOptions
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureCreationRejected
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureVerifier
import kotlinxmlsigner.internal.creation.EnvelopedCreationEngine
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.signature.EcdsaFormatLimits
import kotlinxmlsigner.internal.signature.EcdsaSignatureCurve
import kotlinxmlsigner.internal.signature.EcdsaSignatureFormat
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureRsaPolicy

internal class EngineLifecycleCases(
    private val key: KeyPair,
    private val record: (String) -> Unit,
) {
    private val options =
        XmlEnvelopedSignatureOptions(signatureAlgorithm = XmlSignatureAlgorithm.ECDSA_SHA256)

    suspend fun preflights(): Unit {
        val opaque = UnreadablePrivateKey()
        val xmlLimited = XmlSignatureCreator(xmlLimits = XmlLimits(maxOutputBytes = 0))
        check(
            xmlLimited.createEnveloped(
                xml = SOURCE,
                privateKey = opaque,
                publicKey = key.public,
                options = options,
            ) is XmlSignatureCreationRejected,
        )
        check(opaque.reads == 0)
        record("XML_PREFLIGHT_NO_PRIVATE_ACCESS")
        val canonicalLimited =
            XmlSignatureCreator(signatureLimits = XmlSignatureLimits(maxCanonicalBytes = 0))
        check(
            canonicalLimited.createEnveloped(
                xml = SOURCE,
                privateKey = opaque,
                publicKey = key.public,
                options = options,
            ) is XmlSignatureCreationRejected,
        )
        check(opaque.reads == 0)
        record("CANONICAL_PREFLIGHT_NO_PRIVATE_ACCESS")
    }

    fun invalidNativeKey(): Unit {
        val invalid =
            object : PublicKey {
                override fun getAlgorithm(): String = "unsupported"

                override fun getFormat(): String? = null

                override fun getEncoded(): ByteArray? = null
            }
        val failure = capture { Signature.getInstance("SHA256withECDSA").initVerify(invalid) }
        check(failure is InvalidKeyException)
        record("NATIVE_INVALID_KEY_DISTINCT_FROM_VERIFY_FALSE")
    }

    suspend fun rawAndDerLimits(): Unit {
        val fixed = ByteArray(EC_RAW_BYTES)
        fixed[0] = 0x80.toByte()
        fixed[EC_SCALAR_BYTES] = 0x80.toByte()
        val der =
            EcdsaSignatureFormat.toDer(
                xml = fixed,
                curve = EcdsaSignatureCurve.P256,
                limits = EcdsaFormatLimits(),
            ) {}
        check(der.size == EC_DER_HIGH_COMPONENT_BYTES)
        val roundTrip =
            EcdsaSignatureFormat.toXml(
                der = der,
                curve = EcdsaSignatureCurve.P256,
                limits = EcdsaFormatLimits(maxOutputBytes = EC_RAW_BYTES),
            ) {}
        check(fixed.contentEquals(roundTrip))
        val creator =
            XmlSignatureCreator(
                signatureLimits = XmlSignatureLimits(maxSignatureBytes = EC_RAW_BYTES),
            )
        val xml =
            checkedXml(
                creator.createEnveloped(
                    xml = SOURCE,
                    privateKey = key.private,
                    publicKey = key.public,
                    options = options,
                ),
            )
        requireValid(XmlSignatureVerifier().verify(xml, key.public, requirement()))
        check(rawSignature(xml).size == EC_RAW_BYTES)
        record("RAW64_ALLOWED_NATIVE_DER72_INDEPENDENT_CAP")
    }

    fun lastCheckpoint(): Unit {
        var count = 0
        internalCreate { count++ }
        check(count > 0)
        val expected = CancellationException("synthetic final checkpoint")
        var observed = 0
        val actual = capture {
            internalCreate {
                observed++
                if (observed == count) throw expected
            }
        }
        check(actual === expected && observed == count)
        record("LAST_CHECKPOINT_SAME_CANCELLATION_NO_XML")
    }

    suspend fun concurrent(): Unit = coroutineScope {
        val creator = XmlSignatureCreator()
        val verifier = XmlSignatureVerifier()
        val operations =
            (1..3).map {
                async {
                    val xml =
                        checkedXml(
                            creator.createEnveloped(
                                xml = SOURCE,
                                privateKey = key.private,
                                publicKey = key.public,
                                options = options,
                            ),
                        )
                    requireValid(verifier.verify(xml, key.public, requirement()))
                }
            }
        operations.forEach { it.await() }
        record("SHARED_FACADES_OPERATION_LOCAL_STATE")
    }

    suspend fun cancelled(): Unit = coroutineScope {
        var hasReturned = false
        val operation = launch {
            cancel()
            XmlSignatureCreator()
                .createEnveloped(
                    xml = SOURCE,
                    privateKey = key.private,
                    publicKey = key.public,
                    options = options,
                )
            hasReturned = true
        }
        operation.join()
        check(operation.isCancelled && !hasReturned)
        record("CANCELLED_BEFORE_START_NO_RESULT")
    }

    private fun internalCreate(checkpoint: () -> Unit): String {
        val method =
            checkNotNull(SignatureAlgorithms.canonicalization(SignatureAlgorithms.EXCLUSIVE))
        return EnvelopedCreationEngine(
                xmlLimits = XmlLimits(),
                operationLimits = SignatureOperationLimits(),
                rsaPolicy = SignatureRsaPolicy(),
                idPolicy = XmlIdPolicy(),
                work = XmlSelectionWork(XmlReferenceLimits(), checkpoint),
                signatureMethod = SignatureMethod.ECDSA_SHA256,
            )
            .create(
                xml = SOURCE,
                keyPair = key,
                signedInfoMethod = method,
                referenceMethod = method,
                referenceUri = "",
            )
    }
}

private class UnreadablePrivateKey : PrivateKey {
    var reads: Int = 0
        private set

    override fun getAlgorithm(): String = forbidden()

    override fun getFormat(): String = forbidden()

    override fun getEncoded(): ByteArray = forbidden()

    private fun forbidden(): Nothing {
        reads++
        error("A preflight accessed a private-key handle.")
    }
}
