package kotlinxmlsigner.internal.xades

import kotlinxmlsigner.XmlXadesCertificateBinding
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileAssessment
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.reference.XmlReferenceException
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.signature.SignatureOperationException
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal data class XadesProfileInspectionResult(
    val assessment: XmlXadesProfileAssessment,
    val certificateBinding: XmlXadesCertificateBinding = XmlXadesCertificateBinding.NOT_ASSESSED,
    val claimedSigningTime: String? = null,
    val dataReference: XadesDataReference? = null,
    val unsignedProperties: XmlNodeKey? = null,
    val policy: ClassicEpesPolicyAssessment = ClassicEpesPolicyAssessment.NotAssessed,
)

/** Interprets properties and the data reference checked by the same engine and snapshot. */
internal class XadesProfileInspection(
    private val tree: ProfileSemanticTree,
    private val unsignedScope: XadesUnsignedScope,
) {
    fun inspect(
        verified: SignatureEngineResult,
        profile: XmlXadesProfile,
        expectedPolicy: ClassicEpesPolicyRequirement?,
        certificate: ProfileCertificateIdentity,
    ): XadesProfileInspectionResult {
        if (verified.integrityState != SignatureCheckState.VALID) {
            return XadesProfileInspectionResult(
                XmlXadesProfileAssessment(profile, XmlXadesProfileStatus.NOT_ASSESSED),
            )
        }
        return inspectAuthenticated(
            verified = verified,
            profile = profile,
            expectedPolicy = expectedPolicy,
            certificate = certificate,
        )
    }

    private fun inspectAuthenticated(
        verified: SignatureEngineResult,
        profile: XmlXadesProfile,
        expectedPolicy: ClassicEpesPolicyRequirement?,
        certificate: ProfileCertificateIdentity,
    ): XadesProfileInspectionResult {
        var policy = ClassicEpesPolicyAssessment.NotAssessed
        var binding = XmlXadesCertificateBinding.NOT_ASSESSED
        var time: String? = null
        var data: XadesDataReference? = null
        var unsigned: XmlNodeKey? = null
        var propertyIndex: Int? = null
        val assessment =
            try {
                val parts = ProfileSemanticBinding(tree).locate(verified, profile, unsignedScope)
                unsigned = parts.unsigned
                propertyIndex = parts.propertiesIndex
                data = parts.payloadReference()
                val properties = ProfileSemanticProperties(tree)
                val signed =
                    properties.signatureProperties(
                        parts.properties,
                        profile,
                        expectedPolicy != null,
                    )
                val identity = ProfileSemanticCertificate(tree, certificate)
                val baselineCert = identity.check(signed, profile)
                identity.checkKeyInfo(verified.shape.signature, profile)
                binding = XmlXadesCertificateBinding.MATCH
                baselineCert?.let(identity::checkBaselineHint)
                time = properties.signingTime(signed, profile)
                properties.dataObjects(parts, profile)
                policy = inspectExplicitPolicy(signed, expectedPolicy)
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
        expected: ClassicEpesPolicyRequirement?,
    ): ClassicEpesPolicyAssessment =
        expected?.let { ClassicEpesPolicyInspection(tree, it).inspect(signed) }
            ?: ClassicEpesPolicyAssessment.NotAssessed

    private fun unassessed(profile: XmlXadesProfile, reason: String, index: Int?) =
        XmlXadesProfileAssessment(
            selected = profile,
            status = XmlXadesProfileStatus.NOT_ASSESSED,
            reasonCode = reason,
            signedPropertiesReferenceIndex = index,
        )
}
