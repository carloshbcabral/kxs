package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlClassicEpesPolicy
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlXadesCertificateBinding
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileAssessment
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureCrypto
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.signature.SignatureReferenceCheck
import kotlinxmlsigner.internal.signature.SigningCertificateIdentity
import kotlinxmlsigner.internal.signatureapi.SignatureVerificationSelection
import kotlinxmlsigner.internal.xml.XmlNodeKey

/** Worker-bound inputs. The caller boundary owns the copied certificate bytes. */
internal data class XadesVerificationRequest(
    val signedProfile: XadesSignedProfile,
    val xml: String,
    val certificateDer: ByteArray,
    val requirement: XmlPayloadRequirement,
    val selection: SignatureVerificationSelection,
    val unsignedScope: XadesUnsignedScope = XadesUnsignedScope.BASE_ONLY,
) {
    val profile: XmlXadesProfile
        get() = signedProfile.base

    override fun toString(): String = "XadesVerificationRequest(profile=$profile)"
}

internal data class XadesSignedProfile(
    val base: XmlXadesProfile,
    val explicitPolicy: XmlClassicEpesPolicy? = null,
) {
    companion object {
        val Classic = XadesSignedProfile(XmlXadesProfile.CLASSIC_BES)
        val Baseline = XadesSignedProfile(XmlXadesProfile.BASELINE_B_B)
    }
}

internal data class XadesSigningCertificate(
    val der: ByteArray,
    val certificate: SigningCertificateIdentity,
) {
    override fun toString(): String = "XadesSigningCertificate"
}

internal data class XadesProfileInspectionResult(
    val assessment: XmlXadesProfileAssessment,
    val certificateBinding: XmlXadesCertificateBinding = XmlXadesCertificateBinding.NOT_ASSESSED,
    val claimedSigningTime: String? = null,
    val dataReference: XadesDataReference? = null,
    val unsignedProperties: XmlNodeKey? = null,
    val policy: ClassicEpesPolicyAssessment = ClassicEpesPolicyAssessment.NotAssessed,
)

internal data class XadesDataReference(val index: Int, val target: XmlNodeKey)

/** Interprets properties and the data reference checked by the same engine and snapshot. */
internal class XadesProfileInspection(
    private val tree: ProfileSemanticTree,
    private val crypto: SignatureCrypto,
    private val unsignedScope: XadesUnsignedScope,
) {
    fun inspect(
        verified: SignatureEngineResult,
        request: XadesVerificationRequest,
        certificate: XadesSigningCertificate,
    ): XadesProfileInspectionResult {
        val profile = request.profile
        if (verified.integrityState != SignatureCheckState.VALID) {
            return XadesProfileInspectionResult(
                XmlXadesProfileAssessment(profile, XmlXadesProfileStatus.NOT_ASSESSED),
            )
        }
        return inspectAuthenticated(verified, request.signedProfile, certificate)
    }

    private fun inspectAuthenticated(
        verified: SignatureEngineResult,
        signedProfile: XadesSignedProfile,
        certificate: XadesSigningCertificate,
    ): XadesProfileInspectionResult {
        val profile = signedProfile.base
        var policy = ClassicEpesPolicyAssessment.NotAssessed
        var binding = XmlXadesCertificateBinding.NOT_ASSESSED
        var time: String? = null
        var data: XadesDataReference? = null
        var unsigned: XmlNodeKey? = null
        var propertyIndex: Int? = null
        val assessment =
            try {
                requireSignatureAlgorithms(verified)
                val parts = ProfileSemanticBinding(tree).locate(verified, profile, unsignedScope)
                unsigned = parts.unsigned
                propertyIndex = referenceIndex(verified, parts.propertiesReference)
                data = dataReference(verified, parts)
                val properties = ProfileSemanticProperties(tree)
                val signed = properties.signatureProperties(parts.properties, signedProfile)
                val identity = ProfileSemanticCertificate(tree, crypto)
                val baselineCert = identity.check(signed, certificate, profile)
                identity.checkKeyInfo(verified.shape.signature, certificate, profile)
                binding = XmlXadesCertificateBinding.MATCH
                if (baselineCert != null) {
                    identity.checkBaselineHint(baselineCert, certificate)
                }
                time = properties.signingTime(signed, profile)
                properties.dataObjects(parts, profile)
                policy = inspectExplicitPolicy(signed, signedProfile.explicitPolicy)
                XmlXadesProfileAssessment(
                    selected = profile,
                    status = XmlXadesProfileStatus.CONFORMS,
                    signedPropertiesReferenceIndex = propertyIndex,
                )
            } catch (failure: ProfileSemanticFailure) {
                if (failure.isCertificateMismatch) {
                    binding = XmlXadesCertificateBinding.MISMATCH
                }
                XmlXadesProfileAssessment(
                    selected = profile,
                    status = failure.status,
                    reasonCode = failure.code,
                    signedPropertiesReferenceIndex = propertyIndex,
                )
            } catch (failure: SignatureOperationException) {
                unassessed(profile, "PROFILE_SIGNATURE_" + failure.reason.name, propertyIndex)
            } catch (failure: XmlReferenceException) {
                unassessed(profile, "PROFILE_REFERENCE_" + failure.reason.name, propertyIndex)
            }
        return XadesProfileInspectionResult(
            assessment = assessment,
            certificateBinding = binding,
            claimedSigningTime = time,
            dataReference = data,
            unsignedProperties = unsigned,
            policy = policy,
        )
    }

    private fun inspectExplicitPolicy(
        signed: XmlNodeKey,
        expected: XmlClassicEpesPolicy?,
    ): ClassicEpesPolicyAssessment =
        expected?.let { ClassicEpesPolicyInspection(tree, crypto).inspect(signed, it) }
            ?: ClassicEpesPolicyAssessment.NotAssessed

    private fun requireSignatureAlgorithms(result: SignatureEngineResult) {
        if (
            result.shape.method.uri != SignatureAlgorithms.RSA_SHA256 &&
                result.shape.method.uri != SignatureAlgorithms.ECDSA_SHA256
        ) {
            semanticUnsupported("SIGNATURE_ALGORITHM")
        }
        if (result.shape.canonicalization.isIncludingComments) {
            semanticUnsupported("SIGNED_INFO_CANONICALIZATION")
        }
    }

    private fun unassessed(profile: XmlXadesProfile, reason: String, index: Int?) =
        XmlXadesProfileAssessment(
            selected = profile,
            status = XmlXadesProfileStatus.NOT_ASSESSED,
            reasonCode = reason,
            signedPropertiesReferenceIndex = index,
        )

    private fun dataReference(
        verified: SignatureEngineResult,
        parts: ProfileSemanticParts,
    ): XadesDataReference {
        val transforms = parts.dataReference.reference.transforms
        val leading = transforms.firstOrNull()
        val canonical =
            if (leading?.algorithm == SignatureAlgorithms.ENVELOPED) {
                transforms.drop(1)
            } else {
                transforms
            }
        if (!isPlainCanonicalization(canonical)) {
            semanticUnsupported("DATA_REFERENCE_TRANSFORMS")
        }
        val target =
            parts.dataReference.selection?.targetKey ?: semanticReject("DATA_TARGET_MISSING")
        val snapshot = tree.core.snapshot
        return XadesDataReference(
            index = referenceIndex(verified, parts.dataReference),
            target = if (target == snapshot.documentKey) snapshot.rootKey else target,
        )
    }

    private fun referenceIndex(
        verified: SignatureEngineResult,
        reference: SignatureReferenceCheck,
    ): Int = verified.references.indexOfFirst { it === reference }.also { check(it >= 0) }
}

internal class ProfileSemanticFailure(
    val status: XmlXadesProfileStatus,
    val code: String,
    val isCertificateMismatch: Boolean = false,
) : Exception(code)

internal fun semanticReject(code: String): Nothing =
    throw ProfileSemanticFailure(XmlXadesProfileStatus.REJECTED, code)

internal fun semanticUnsupported(code: String): Nothing =
    throw ProfileSemanticFailure(XmlXadesProfileStatus.UNSUPPORTED, code)

internal fun semanticCertificateMismatch(code: String): Nothing =
    throw ProfileSemanticFailure(XmlXadesProfileStatus.REJECTED, code, isCertificateMismatch = true)
