package kotlinxmlsigner.internal.signature

import dev.whyoleg.cryptography.BinarySize.Companion.bits
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.RSA
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlin.io.encoding.Base64
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.internal.crypto.Sha2
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.xades.DerXadesBindingVerifier
import kotlinxmlsigner.internal.xades.DerXadesProfileVerifier
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val DS = SignatureAlgorithms.NAMESPACE
private const val CANONICAL = SignatureAlgorithms.C14N10
private const val RSA_METHOD = SignatureAlgorithms.RSA_SHA256
private const val PAYLOAD = """<Value Id="p">one</Value>"""

/**
 * Literal canonical XML with an ephemeral signer. No product serializer or private key encoding.
 */
internal class WirePolicyFixture {
    private val provider = CryptographyProvider.Default
    private val keys =
        provider
            .get(RSA.PKCS1)
            .keyPairGenerator(keySize = 2048.bits, digest = SHA256)
            .generateKeyBlocking()

    fun spki(): ByteArray = keys.publicKey.encodeToByteArrayBlocking(RSA.PublicKey.Format.DER)

    fun direct(digest: Sha2): String =
        document(payload = PAYLOAD, refs = reference(uri = "#p", text = PAYLOAD, digest = digest))

    fun mixed(): String {
        val second = """<Value Id="q">two</Value>"""
        val third = """<Value Id="r">three</Value>"""
        val refs =
            reference(uri = "#p", text = PAYLOAD, digest = Sha2.SHA_512) +
                reference(uri = "#q", text = second, digest = Sha2.SHA_256) +
                reference(uri = "#r", text = third, digest = Sha2.SHA_384)
        return document(PAYLOAD + second + third, refs)
    }

    fun decoded(digest: Sha2): String {
        val payload = """<Value Id="p">YQ==</Value>"""
        val transform =
            """<ds:Transforms><ds:Transform Algorithm="${SignatureAlgorithms.BASE64}"></ds:Transform></ds:Transforms>"""
        val ref = reference(uri = "#p", text = "a", digest = digest, transform = transform)
        return document(payload, ref)
    }

    fun manifest(digest: Sha2): String {
        val child = reference(uri = "#p", text = PAYLOAD, digest = digest)
        val body = """<ds:Manifest xmlns:ds="$DS" Id="m">$child</ds:Manifest>"""
        val ref = reference(uri = "#m", text = body, digest = Sha2.SHA_256)
        return document(payload = PAYLOAD, refs = ref, extra = "<ds:Object>$body</ds:Object>")
    }

    private fun reference(uri: String, text: String, digest: Sha2, transform: String = ""): String {
        val value =
            provider.get(digest.algorithmId()).hasher().hashBlocking(text.encodeToByteArray())
        val method =
            when (digest) {
                Sha2.SHA_256 -> SignatureAlgorithms.SHA256
                Sha2.SHA_384 -> SHA384_URI
                Sha2.SHA_512 -> SHA512_URI
            }
        return """<ds:Reference URI="$uri">$transform<ds:DigestMethod Algorithm="$method">""" +
            "</ds:DigestMethod><ds:DigestValue>${Base64.encode(value)}</ds:DigestValue></ds:Reference>"
    }

    private fun document(payload: String, refs: String, extra: String = ""): String {
        val info =
            """<ds:SignedInfo xmlns:ds="$DS"><ds:CanonicalizationMethod Algorithm="$CANONICAL">""" +
                """</ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="$RSA_METHOD"></ds:SignatureMethod>""" +
                "$refs</ds:SignedInfo>"
        val signature =
            keys.privateKey.signatureGenerator().generateSignatureBlocking(info.encodeToByteArray())
        return """<Envelope>$payload<ds:Signature xmlns:ds="$DS">$info""" +
            "<ds:SignatureValue>${Base64.encode(signature)}</ds:SignatureValue>$extra</ds:Signature></Envelope>"
    }

    fun bind(xml: String) {
        val (tree, signature) = prepare(xml) {}
        val reader =
            DerXadesBindingVerifier(tree, SignatureOperationLimits(), XmlLimits().maxOutputBytes)
        val _ =
            reader.verify(
                signature = signature,
                spki = spki(),
                profile = XmlXadesProfile.BASELINE_B_B,
            )
    }

    fun inspect(xml: String, certificate: ByteArray) {
        val (tree, signature) = prepare(xml) {}
        val reader =
            DerXadesProfileVerifier(tree, SignatureOperationLimits(), XmlLimits().maxOutputBytes)
        val _ =
            reader.verify(
                signature = signature,
                certificateDer = certificate,
                profile = XmlXadesProfile.BASELINE_B_B,
            )
    }

    private fun prepare(xml: String, checkpoint: () -> Unit): Pair<SignatureTree, XmlNodeKey> {
        val work = XmlSelectionWork(XmlReferenceLimits(), checkpoint)
        val ids = XmlIdPolicy(listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")))
        val snapshot = XmlSnapshot.prepare(xml = xml, idPolicy = ids, work = work)
        val tree = SignatureTree(snapshot, work)
        return tree to tree.elements(snapshot.rootKey).last()
    }

    fun verify(
        xml: String,
        options: WireCheck = WireCheck(),
        key: ByteArray = spki(),
        checkpoint: () -> Unit = {},
    ): SignatureEngineResult {
        var isReady = false
        val (tree, signature) = prepare(xml) { if (isReady) checkpoint() }
        val operation =
            DerXmlSignatureVerifier(
                tree = tree,
                limits = options.limits,
                xmlOutputLimit = XmlLimits().maxOutputBytes,
                manifestLimits = options.manifest,
            )
        isReady = true
        return operation.verify(
            signature = signature,
            spki = key,
            wirePolicy = options.policy,
            allowExtendedTransforms = options.areExtendedTransformsAllowed,
        )
    }
}

internal data class WireCheck(
    val policy: SignatureWirePolicy = SignatureWirePolicy.SHA2,
    val limits: SignatureOperationLimits = SignatureOperationLimits(),
    val manifest: XmlSignatureManifestLimits? = null,
    val areExtendedTransformsAllowed: Boolean = false,
)

// These fixture payloads and SignedInfo are already canonical UTF-8 with no ignorable spaces.
internal fun mixedCanonicalSize(xml: String): Int {
    val infoEnd = "</ds:SignedInfo>"
    val start = xml.indexOf("<ds:SignedInfo")
    val end = xml.indexOf(infoEnd) + infoEnd.length
    val payloads = xml.substringAfter("<Envelope>").substringBefore("<ds:Signature ")
    return (xml.substring(startIndex = start, endIndex = end) + payloads).encodeToByteArray().size
}
