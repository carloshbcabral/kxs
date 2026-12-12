package kotlinxmlsigner.internal.xades

import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinxmlsigner.XmlXadesCertificateBinding
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.signature.SignatureCheckState
import kotlinxmlsigner.internal.signature.SignatureEngineResult
import kotlinxmlsigner.internal.xml.XmlNodeKey

internal const val DATA_ATTRIBUTES = """Id="r" URI="#p""""
internal const val TYPED_ATTRIBUTES = """Type="$PROPERTIES_TYPE" URI="#sp""""

internal fun SignedProfileFixture.document(
    properties: String = properties(XmlXadesProfile.CLASSIC_BES),
    references: String =
        reference(DATA_ATTRIBUTES) + reference(attributes = TYPED_ATTRIBUTES, text = properties),
    objects: String = qualifying(properties),
): String = signedEnvelope(references = references, objects = objects)

internal fun SignedProfileFixture.authenticate(
    xml: String,
    selected: XmlXadesProfile = XmlXadesProfile.CLASSIC_BES,
    scope: XadesUnsignedScope = XadesUnsignedScope.BASE_ONLY,
): AuthenticatedProfile {
    val prepared = prepare(xml)
    val checked = prepared.verifier.verify(prepared.signature, der, selected)
    val engine = checked.result
    assertEquals(expected = SignatureCheckState.VALID, actual = engine.signatureState)
    assertTrue(engine.references.isNotEmpty())
    for (check in engine.references) {
        assertEquals(
            expected = SignatureCheckState.VALID,
            actual = check.state,
            message = check.reference.uri,
        )
        assertSame(
            expected = prepared.tree.snapshot,
            actual = assertNotNull(check.selection).snapshot,
        )
    }
    assertEquals(expected = SignatureCheckState.VALID, actual = engine.integrityState)
    val semantic = ProfileSemanticTree(prepared.tree)
    val inspection =
        if (scope == XadesUnsignedScope.BASE_ONLY) {
            checked.inspection
        } else {
            XadesProfileInspection(semantic, scope)
                .inspect(
                    verified = engine,
                    profile = selected,
                    expectedPolicy = null,
                    certificate =
                        DerProfileCertificate(der.copyOf(), prepared.tree.work.checkpoint),
                )
        }
    assertEquals(expected = selected, actual = inspection.assessment.selected)
    assertSame(expected = ClassicEpesPolicyAssessment.NotAssessed, actual = inspection.policy)
    return AuthenticatedProfile(semantic, engine, inspection)
}

internal class AuthenticatedProfile(
    val tree: ProfileSemanticTree,
    val engine: SignatureEngineResult,
    val inspection: XadesProfileInspectionResult,
) {
    fun outcome(status: XmlXadesProfileStatus, reason: String?, index: Int? = 1) {
        val assessment = inspection.assessment
        assertEquals(expected = status, actual = assessment.status, message = assessment.reasonCode)
        assertEquals(expected = reason, actual = assessment.reasonCode)
        assertEquals(expected = index, actual = assessment.signedPropertiesReferenceIndex)
    }

    fun unbound(
        reason: String,
        status: XmlXadesProfileStatus = XmlXadesProfileStatus.REJECTED,
        index: Int? = null,
    ) {
        outcome(status, reason, index)
        assertNull(inspection.dataReference)
        assertNull(inspection.unsignedProperties)
        assertNull(inspection.claimedSigningTime)
        assertEquals(
            expected = XmlXadesCertificateBinding.NOT_ASSESSED,
            actual = inspection.certificateBinding,
        )
    }

    fun metadata(
        status: XmlXadesProfileStatus,
        reason: String?,
        dataIndex: Int = 0,
        unsigned: XmlNodeKey? = null,
    ) {
        outcome(status, reason, 1 - dataIndex)
        val payload = tree.core.elements(tree.core.snapshot.rootKey).first()
        assertEquals(
            expected = XadesDataReference(dataIndex, payload),
            actual = inspection.dataReference,
        )
        assertEquals(expected = unsigned, actual = inspection.unsignedProperties)
        assertEquals(expected = FIXTURE_SIGNING_TIME, actual = inspection.claimedSigningTime)
        assertEquals(
            expected = XmlXadesCertificateBinding.MATCH,
            actual = inspection.certificateBinding,
        )
    }
}
