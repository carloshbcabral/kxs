package kotlinxmlsigner.privatecoverage.signaturegap

import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import kotlinxmlsigner.internal.creation.AppendSignatureEvaluation
import kotlinxmlsigner.internal.reference.XmlIdPolicy
import kotlinxmlsigner.internal.reference.XmlNodeSelection
import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot
import kotlinxmlsigner.internal.signature.SignatureCanonicalWork
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureFailure
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureReferenceCheck
import kotlinxmlsigner.internal.signature.SignatureShapeParser
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.xml.XmlIdRegistration

private const val APPEND_CANONICAL_CAP = 1_048_576
private const val SIGNATURE_VALUE_OPEN = "<ds:SignatureValue>"
private const val SIGNATURE_VALUE_CLOSE = "</ds:SignatureValue>"

/** Real parsed descriptors; injected check states exercise guards, never cryptographic validity. */
internal class GapAppendFixture(
    inputs: GapInputs,
    checkpoint: () -> Unit,
    val xml: String = inputs.bytes("base/source.xml").toString(Charsets.UTF_8),
) {
    val work = XmlSelectionWork(limits = XmlReferenceLimits(), checkpoint = checkpoint)
    val snapshot =
        XmlSnapshot.prepare(
            xml = xml,
            idPolicy =
                XmlIdPolicy(
                    registrations = listOf(XmlIdRegistration(namespaceUri = "", localName = "Id")),
                    checkpoint = checkpoint,
                ),
            work = work,
        )
    val shape =
        SignatureShapeParser(SignatureTree(snapshot, work), SignatureOperationLimits())
            .parse(checkNotNull(snapshot.findId("sig1")))

    fun reference(
        state: SignatureCheckState = SignatureCheckState.VALID,
        failure: SignatureFailure? = null,
    ): SignatureReferenceCheck =
        SignatureReferenceCheck(
            reference = shape.references.single(),
            state = state,
            failure = failure,
        )

    fun result(
        signatureState: SignatureCheckState = SignatureCheckState.VALID,
        references: List<SignatureReferenceCheck> = listOf(reference()),
    ): SignatureEngineResult = SignatureEngineResult(shape, signatureState, references)

    fun evaluation(): AppendSignatureEvaluation {
        val selected =
            XmlNodeSelection.Builder(snapshot, work)
                .includeSubtree(shape.signedInfo)
                .build(shape.signedInfo)
        val signedInfo =
            SignatureCanonicalWork(SignatureOperationLimits(), APPEND_CANONICAL_CAP, work)
                .write(selected, shape.canonicalization, isSignedInfo = true)
        return AppendSignatureEvaluation(result(), signedInfo, signedInfo.size.toLong())
    }

    fun changedSignedInfoXml(): String {
        val opening = "<ds:SignedInfo>"
        check(xml.indexOf(opening) >= 0 && xml.indexOf(opening) == xml.lastIndexOf(opening))
        return xml.replace(oldValue = opening, newValue = "$opening ")
    }

    fun changedSignatureValueXml(): String {
        val opening = xml.indexOf(SIGNATURE_VALUE_OPEN)
        check(opening >= 0 && opening == xml.lastIndexOf(SIGNATURE_VALUE_OPEN))
        val start = opening + SIGNATURE_VALUE_OPEN.length
        val end = xml.indexOf(SIGNATURE_VALUE_CLOSE, startIndex = start)
        check(end >= start && end == xml.lastIndexOf(SIGNATURE_VALUE_CLOSE))
        val changed = shape.signatureValue.copyOf()
        check(changed.isNotEmpty())
        changed[0] = (changed[0].toInt() xor 1).toByte()
        return xml.replaceRange(
            startIndex = start,
            endIndex = end,
            replacement = Base64.getEncoder().encodeToString(changed),
        )
    }
}

/** Public SPKI already pinned and hash-checked by GapInputs; no new fixture or private key. */
internal fun GapInputs.appendPublicKey(): PublicKey =
    KeyFactory.getInstance("RSA")
        .generatePublic(X509EncodedKeySpec(bytes("rsa8192/RSA8192.public.x509")))
