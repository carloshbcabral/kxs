package kotlinxmlsigner.internal.soap

import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.internal.c14n.CanonicalProjectionBudget
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureProjectionRequest
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureShape
import kotlinxmlsigner.internal.signature.SignatureTree
import kotlinxmlsigner.internal.signature.SignatureVerificationEngine
import kotlinxmlsigner.internal.signature.rejectSignature

internal data class SoapSignatureCheck(
    val result: SignatureEngineResult,
    val authenticated: SoapSignatureTargets?,
    val authenticatedToken: SoapPart?,
)

/** Binds the selected SOAP parts to the verified same-document XMLDSig references. */
internal class SoapProfileSignature(
    private val tree: SignatureTree,
    private val engine: SignatureVerificationEngine,
) {
    fun verify(
        expectedTarget: String?,
        requiresTimestamp: Boolean,
        requiredHeaders: List<XmlExpandedName>,
        credential: SoapVerificationCredential,
        budget: CanonicalProjectionBudget,
    ): SoapSignatureCheck {
        val targets =
            SoapSignatureLayout(tree).select(expectedTarget, requiresTimestamp, requiredHeaders)
        val (key, token) =
            when (credential) {
                is SoapVerificationCredential.Key -> {
                    credential.key to null
                }
                is SoapVerificationCredential.Pinned -> {
                    val selected = credential.selectToken(tree, targets.signature)
                    selected.verificationKey to selected
                }
            }
        val parts =
            (listOfNotNull(targets.body, targets.timestamp, token?.part) + targets.headers.values)
                .associateBy {
                    "#${it.id}"
                }
        val profile =
            engine.verifyProjectedProfile(targets.signature, listOf(key)) { shape ->
                token?.requireReference(shape)
                checkShape(shape, parts)
                shape.references
                    .mapIndexed { index, reference ->
                        index to
                            SignatureProjectionRequest(
                                target = parts.getValue(reference.uri).node,
                                referenceIndex = index,
                                budget = budget,
                            )
                    }
                    .toMap()
            }
        val result = profile.result
        val authenticated = targets.takeIf { result.integrityState == SignatureCheckState.VALID }
        if (authenticated != null) {
            token?.requireCoverage(result)
            for (reference in result.references) {
                val selected = reference.selection
                if (
                    selected?.snapshot !== tree.snapshot ||
                        selected.targetKey != parts.getValue(reference.reference.uri).node
                ) {
                    rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
                }
            }
        }
        return SoapSignatureCheck(
            result = result,
            authenticated = authenticated,
            authenticatedToken = token?.part.takeIf { authenticated != null },
        )
    }

    private fun checkShape(shape: SignatureShape, parts: Map<String, SoapPart>) {
        val uris = shape.references.map { it.uri }
        if (uris.size != parts.size || uris.toSet() != parts.keys) {
            rejectSignature(SignatureRejection.SIGNATURE_SELECTION)
        }
        for (reference in shape.references) {
            if (reference.type == SignatureAlgorithms.MANIFEST) {
                rejectSignature(SignatureRejection.UNSUPPORTED_MANIFEST)
            }
            if (reference.transforms.singleOrNull()?.algorithm != SignatureAlgorithms.EXCLUSIVE) {
                rejectSignature(SignatureRejection.UNSUPPORTED_TRANSFORM)
            }
        }
    }
}
