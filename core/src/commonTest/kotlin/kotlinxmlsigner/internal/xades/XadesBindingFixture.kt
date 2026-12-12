package kotlinxmlsigner.internal.xades

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.SHA256
import kotlin.io.encoding.Base64
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.internal.crypto.Sha2
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureMethod
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xml.XmlIdRegistration

private const val DS = SignatureAlgorithms.NAMESPACE
private const val DATA = """<Payload Id="p">data</Payload>"""
private const val PROPERTIES =
    """<x:SignedProperties xmlns:x="$PROFILE_NS" Id="sp"><x:SignedSignatureProperties>""" +
        """</x:SignedSignatureProperties></x:SignedProperties>"""

internal enum class BindingCase {
    DATA_FIRST,
    PROPERTIES_FIRST,
    DATA_COMMENTS,
    INFO_COMMENTS,
    UNSIGNED,
    BAD_SIGNATURE,
}

/** Independent literal canonical forms signed in memory. Only the public key leaves the fixture. */
internal class XadesBindingFixture(
    curve: EC.Curve = EC.Curve.P256,
    private val method: SignatureMethod = SignatureMethod.ECDSA_SHA256,
    private val digest: Sha2 = Sha2.SHA_256,
) {
    private val provider = CryptographyProvider.Default
    private val keys = provider.get(ECDSA).keyPairGenerator(curve).generateKeyBlocking()

    fun document(case: BindingCase = BindingCase.DATA_FIRST): String {
        val data = reference(isPayload = true, withComments = case == BindingCase.DATA_COMMENTS)
        val props = reference(isPayload = false, withComments = false)
        val refs = if (case == BindingCase.PROPERTIES_FIRST) props + data else data + props
        val canonical = canonicalization(case == BindingCase.INFO_COMMENTS)
        val info =
            """<ds:SignedInfo xmlns:ds="$DS"><ds:CanonicalizationMethod Algorithm="$canonical">""" +
                """</ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="${method.uri}">""" +
                "</ds:SignatureMethod>$refs</ds:SignedInfo>"
        val signed = if (case == BindingCase.BAD_SIGNATURE) "$info " else info
        val value =
            keys.privateKey
                .signatureGenerator(digest.algorithmId(), ECDSA.SignatureFormat.RAW)
                .generateSignatureBlocking(signed.encodeToByteArray())
        val unsigned = if (case == BindingCase.UNSIGNED) "<x:UnsignedProperties/>" else ""
        return """<Envelope>$DATA<ds:Signature xmlns:ds="$DS" Id="s">$info""" +
            "<ds:SignatureValue>${Base64.encode(value)}</ds:SignatureValue><ds:Object>" +
            """<x:QualifyingProperties xmlns:x="$PROFILE_NS" Target="#s">$PROPERTIES$unsigned""" +
            "</x:QualifyingProperties></ds:Object></ds:Signature></Envelope>"
    }

    private fun reference(isPayload: Boolean, withComments: Boolean): String {
        val attributes = if (isPayload) """URI="#p"""" else """Type="$PROPERTIES_TYPE" URI="#sp""""
        val text = if (isPayload) DATA else PROPERTIES
        val bytes = provider.get(SHA256).hasher().hashBlocking(text.encodeToByteArray())
        val algorithm = canonicalization(withComments)
        return """<ds:Reference $attributes><ds:Transforms><ds:Transform Algorithm="$algorithm">""" +
            """</ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="${SignatureAlgorithms.SHA256}">""" +
            "</ds:DigestMethod><ds:DigestValue>${Base64.encode(bytes)}</ds:DigestValue></ds:Reference>"
    }

    private fun canonicalization(withComments: Boolean): String =
        if (withComments) SignatureAlgorithms.EXCLUSIVE_COMMENTS else SignatureAlgorithms.EXCLUSIVE

    fun verify(
        xml: String = document(),
        profile: XmlXadesProfile = XmlXadesProfile.BASELINE_B_B,
        limits: SignatureOperationLimits = SignatureOperationLimits(),
        checkpoint: () -> Unit = {},
    ): XadesBindingResult {
        var isReady = false
        val work = XmlSelectionWork(XmlReferenceLimits()) { if (isReady) checkpoint() }
        val ids = XmlIdPolicy(listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")))
        val snapshot = XmlSnapshot.prepare(xml = xml, idPolicy = ids, work = work)
        val tree = SignatureTree(snapshot, work)
        val children = tree.elements(snapshot.rootKey)
        val verifier = DerXadesBindingVerifier(tree, limits, XmlLimits().maxOutputBytes)
        val spki = keys.publicKey.encodeToByteArrayBlocking(EC.PublicKey.Format.DER)
        isReady = true
        val outcome = verifier.verify(signature = children.last(), spki = spki, profile = profile)
        val binding = outcome.binding
        if (binding is XadesBinding.Bound) {
            check(binding.payload.target == children.first())
        }
        return outcome
    }
}
