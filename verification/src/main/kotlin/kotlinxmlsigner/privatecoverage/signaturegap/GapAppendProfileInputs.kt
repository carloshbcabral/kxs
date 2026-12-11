package kotlinxmlsigner.privatecoverage.signaturegap

import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.XmlLimits
import kotlinxmlsigner.XmlSignatureLimits
import kotlinxmlsigner.XmlSignatureReceiptLimits
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureRsaPolicy
import kotlinxmlsigner.internal.creation.AppendCreationContext
import kotlinxmlsigner.internal.creation.AppendSignatureProfile
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureShape
import kotlinxmlsigner.internal.signature.SignatureShapeParser
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationOptions
import kotlinxmlsigner.internal.xml.XmlIdRegistration
import kotlinxmlsigner.internal.xml.XmlNodeKey

private const val APPEND_GAP_XML_LIMIT = 16_384

/**
 * Real parsed descriptors only; the placeholder SignatureValue asserts no cryptographic validity.
 */
internal class GapAppendProfileFixture(
    checkpoint: () -> Unit,
    val xml: String = gapAppendProfileXml(),
) {
    val work: XmlSelectionWork =
        XmlSelectionWork(limits = XmlReferenceLimits(), checkpoint = checkpoint)
    val idPolicy: XmlIdPolicy =
        XmlIdPolicy(registrations = listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")))
    val snapshot: XmlSnapshot = XmlSnapshot.prepare(xml = xml, idPolicy = idPolicy, work = work)
    val signature: XmlNodeKey = key("sig")
    val shape: SignatureShape =
        SignatureShapeParser(SignatureTree(snapshot, work), SignatureOperationLimits())
            .parse(signature)
    val profile: AppendSignatureProfile = AppendSignatureProfile(snapshot, work)

    fun key(id: String): XmlNodeKey = checkNotNull(snapshot.findId(id))

    fun canonicalSignedInfo(
        source: XmlSnapshot = snapshot,
        descriptor: SignatureShape = shape,
    ): ByteArray =
        SignatureCanonicalWork(
                limits = SignatureOperationLimits(),
                xmlOutputLimit = APPEND_GAP_XML_LIMIT,
                work = work,
            )
            .write(
                selection =
                    XmlNodeSelection.Builder(source, work)
                        .includeSubtree(descriptor.signedInfo)
                        .build(descriptor.signedInfo),
                method = descriptor.canonicalization,
                isSignedInfo = true,
            )

    fun context(
        workerDispatcher: CoroutineDispatcher,
        signatureLimits: XmlSignatureLimits = XmlSignatureLimits(),
    ): AppendCreationContext =
        AppendCreationContext(
            limits =
                SignatureVerificationOptions(
                    xml = XmlLimits(),
                    reference = XmlSignatureReferenceLimits(),
                    signature = signatureLimits,
                    receipt = XmlSignatureReceiptLimits(),
                    rsa = XmlSignatureRsaPolicy(),
                ),
            idPolicy = idPolicy,
            work = work,
            receiptLimits = XmlSignatureReceiptLimits(),
            workerDispatcher = workerDispatcher,
        )
}

internal fun gapAppendProfileReference(uri: String = "#A", type: String = ""): String =
    """
    <ds:Reference URI="$uri"$type>
      <ds:Transforms><ds:Transform Algorithm="${SignatureAlgorithms.EXCLUSIVE}"/></ds:Transforms>
      <ds:DigestMethod Algorithm="${SignatureAlgorithms.SHA256}"/>
      <ds:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</ds:DigestValue>
    </ds:Reference>
    """
        .trimIndent()

internal fun gapAppendProfileXml(
    references: String = gapAppendProfileReference(),
    canonicalization: String = SignatureAlgorithms.EXCLUSIVE,
    extraSignatureChild: String = "",
    nested: Boolean = false,
    metadata: Boolean = false,
): String {
    val signature =
        """
        <ds:Signature Id="sig">
          <ds:SignedInfo>
            <ds:CanonicalizationMethod Algorithm="$canonicalization"/>
            <ds:SignatureMethod Algorithm="${SignatureAlgorithms.RSA_SHA256}"/>
            $references
          </ds:SignedInfo>
          <ds:SignatureValue>AA==</ds:SignatureValue>
          $extraSignatureChild
        </ds:Signature>
        """
            .trimIndent()
    val body = if (nested) "<e:Holder>$signature</e:Holder>" else signature
    val envelope =
        """
        <e:Envelope xmlns:e="urn:append-gap" xmlns:p="urn:append-payload"
          xmlns:ds="${SignatureAlgorithms.NAMESPACE}" Id="root">
          <p:A Id="A"><p:C Id="C">alpha</p:C></p:A>
          <p:B Id="B">beta</p:B>
          $body
        </e:Envelope>
        """
            .trimIndent()
    return if (metadata) {
        "<?before payload?><!--before-->$envelope<!--after--><?after payload?>"
    } else {
        envelope
    }
}
