package kotlinxmlsigner.internal.signature

import dev.whyoleg.cryptography.BinarySize.Companion.bits
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.RSA
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlin.io.encoding.Base64
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.c14n.CanonicalProjectionLimits
import kotlinxmlsigner.internal.crypto.Sha2
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xml.XmlIdRegistration

private const val PAYLOAD = """<Payload xml:id="p">kxs</Payload>"""
private const val DS = SignatureAlgorithms.NAMESPACE

/**
 * Sign literal canonical bytes with an ephemeral private key. No verifier or XML writer is used.
 */
internal class XmlSignatureFixture {
    private val width = 2048.bits
    private val provider = CryptographyProvider.Default
    private val pair =
        provider
            .get(RSA.PKCS1)
            .keyPairGenerator(keySize = width, digest = SHA256)
            .generateKeyBlocking()
    private val payload = reference(uri = "#p", text = PAYLOAD)
    private val info = signedInfo(reference = payload, algorithm = SignatureAlgorithms.RSA_SHA256)
    val xml = document(info, sign(info))
    val canonicalBytes: Int = info.encodeToByteArray().size + PAYLOAD.encodeToByteArray().size

    fun publicKey(): ByteArray = pair.publicKey.encodeToByteArrayBlocking(RSA.PublicKey.Format.DER)

    fun twoReferences(): String {
        val other = """<Other xml:id="q">second</Other>"""
        val both =
            signedInfo(
                reference = payload + reference(uri = "#q", text = other),
                algorithm = SignatureAlgorithms.RSA_SHA256,
            )
        return document(both, sign(both))
            .replace(oldValue = "</Payload>", newValue = "</Payload>$other")
    }

    fun manifest(): String {
        val declaration = """<ds:Manifest xmlns:ds="$DS" Id="m">$payload</ds:Manifest>"""
        val parent =
            signedInfo(
                reference = reference(uri = "#m", text = declaration),
                algorithm = SignatureAlgorithms.RSA_SHA256,
            )
        return document(parent, sign(parent), "<ds:Object>$declaration</ds:Object>")
    }

    fun verifyEc(curve: EC.Curve, method: SignatureMethod, digest: Sha2): SignatureEngineResult {
        val keys = provider.get(ECDSA).keyPairGenerator(curve).generateKeyBlocking()
        val signed = signedInfo(reference = payload, algorithm = method.uri)
        val value =
            keys.privateKey
                .signatureGenerator(digest.algorithmId(), ECDSA.SignatureFormat.RAW)
                .generateSignatureBlocking(signed.encodeToByteArray())
        return verify(
            input = document(signed, value),
            key = keys.publicKey.encodeToByteArrayBlocking(EC.PublicKey.Format.DER),
        )
    }

    private fun sign(text: String): ByteArray =
        pair.privateKey.signatureGenerator().generateSignatureBlocking(text.encodeToByteArray())

    private fun reference(uri: String, text: String): String {
        val digest =
            Base64.encode(provider.get(SHA256).hasher().hashBlocking(text.encodeToByteArray()))
        return """<ds:Reference URI="$uri"><ds:DigestMethod Algorithm="${SignatureAlgorithms.SHA256}">""" +
            "</ds:DigestMethod><ds:DigestValue>$digest</ds:DigestValue></ds:Reference>"
    }

    private fun signedInfo(reference: String, algorithm: String): String =
        """<ds:SignedInfo xmlns:ds="$DS">""" +
            """<ds:CanonicalizationMethod Algorithm="${SignatureAlgorithms.EXCLUSIVE}">""" +
            """</ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="$algorithm">""" +
            "</ds:SignatureMethod>$reference</ds:SignedInfo>"

    private fun document(signed: String, signature: ByteArray, extra: String = ""): String =
        """<Envelope>$PAYLOAD<ds:Signature xmlns:ds="$DS">""" +
            signed.replace(oldValue = " xmlns:ds=\"$DS\"", newValue = "") +
            "<ds:SignatureValue>${Base64.encode(signature)}</ds:SignatureValue>" +
            "$extra</ds:Signature></Envelope>"

    fun verify(
        input: String = xml,
        key: ByteArray = publicKey(),
        limits: SignatureOperationLimits = SignatureOperationLimits(),
        options: WireOptions = WireOptions(),
        checkpoint: () -> Unit = {},
    ): SignatureEngineResult {
        var isReady = false
        val work =
            XmlSelectionWork(
                limits = XmlReferenceLimits(),
                checkpoint = {
                    if (isReady) {
                        checkpoint()
                    }
                },
                frame = null,
            )
        val ids =
            XmlIdPolicy(
                registrations = listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")),
            )
        val snapshot = XmlSnapshot.prepare(xml = input, idPolicy = ids, work = work)
        val tree = SignatureTree(snapshot, work)
        val children = tree.elements(snapshot.rootKey)
        val projection =
            if (options.isProjectionRequested) {
                SignatureProjectionRequest(
                    target = children.first(),
                    referenceIndex = 0,
                    budget =
                        CanonicalProjectionBudget(CanonicalProjectionLimits(), work.checkpoint),
                )
            } else {
                null
            }
        val verifier =
            DerXmlSignatureVerifier(
                tree = tree,
                limits = limits,
                xmlOutputLimit = options.output,
                projection = projection,
                manifestLimits = options.manifest,
            )
        isReady = true
        return verifier.verify(children.last(), key)
    }
}

internal data class WireOptions(
    val output: Int = XmlLimits().maxOutputBytes,
    val manifest: XmlSignatureManifestLimits? = null,
    val isProjectionRequested: Boolean = false,
)
