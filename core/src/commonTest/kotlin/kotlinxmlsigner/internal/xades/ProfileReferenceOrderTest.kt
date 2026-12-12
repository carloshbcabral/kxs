package kotlinxmlsigner.internal.xades

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlinxmlsigner.XmlXadesCertificateBinding
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCheckState

private const val OTHER_TYPED = """Type="$PROPERTIES_TYPE" URI="#p""""
private const val REFERENCE_COUNT = "SIGNED_PROPERTIES_REFERENCE_CARDINALITY"

internal class ProfileReferenceOrderTest {
    private val fixture = SignedProfileFixture()
    private val data = fixture.reference(DATA_ATTRIBUTES)
    private val properties = fixture.properties(XmlXadesProfile.CLASSIC_BES)
    private val typed = fixture.reference(attributes = TYPED_ATTRIBUTES, text = properties)

    @Test
    fun requireOneTypedReference() {
        val untyped = fixture.reference(attributes = """URI="#sp"""", text = properties)
        val duplicate = fixture.reference(OTHER_TYPED) + typed
        for (references in listOf(data + untyped, duplicate)) {
            val xml = fixture.document(references = references)
            fixture.authenticate(xml).unbound(REFERENCE_COUNT)
        }
    }

    @Test
    fun checkPropertiesIdFirst() {
        val anonymous = properties.replace(oldValue = """ Id="sp"""", newValue = "")
        val missing = fixture.document(properties = anonymous, references = data)
        fixture.authenticate(missing).unbound("SIGNED_PROPERTIES_ID_MISSING")
        val wrong = fixture.document(references = fixture.reference(OTHER_TYPED))
        fixture.authenticate(wrong).unbound("SIGNED_PROPERTIES_REFERENCE_URI")
        val extra = fixture.document(references = data + typed + fixture.reference("""URI="#p""""))
        fixture
            .authenticate(extra)
            .unbound("ONE_ORDINARY_DATA_REFERENCE_ONLY", XmlXadesProfileStatus.UNSUPPORTED)
    }

    @Test
    fun bindByTypeAndOriginalIndex() {
        val signed =
            properties.replace(
                oldValue = "<x:SignedSignatureProperties>",
                newValue = "<?note retained?><x:SignedSignatureProperties>",
            )
        val reference =
            fixture.reference(
                attributes = TYPED_ATTRIBUTES,
                text = signed,
                transform = SignatureAlgorithms.C14N10,
            )
        val xml = fixture.document(properties = signed, references = reference + data)
        val checked = fixture.authenticate(xml)
        checked.metadata(XmlXadesProfileStatus.CONFORMS, null, dataIndex = 1)
        val selection = assertNotNull(checked.engine.references.first().selection)
        val key = assertNotNull(selection.targetKey)
        val tree = checked.tree
        val obj =
            tree.one(
                checked.engine.shape.signature,
                local = "Object",
                namespace = SignatureAlgorithms.NAMESPACE,
            )
        val expected = tree.one(tree.one(obj, "QualifyingProperties"), "SignedProperties")
        assertEquals(expected = expected, actual = key)
        assertEquals(expected = mapOf("Id" to "sp"), actual = tree.attributes(key, setOf("Id")))
    }

    @Test
    fun checkAlgorithmBeforeObject() {
        val xml =
            fixture.signedEnvelope(
                references = data,
                objects = "",
                method = SignatureAlgorithms.EXCLUSIVE_COMMENTS,
            )
        fixture
            .authenticate(xml)
            .unbound("SIGNED_INFO_CANONICALIZATION", XmlXadesProfileStatus.UNSUPPORTED)
    }

    @Test
    fun checkTransformsInOrder() {
        val transformedData =
            fixture.reference(
                attributes = DATA_ATTRIBUTES,
                transform = SignatureAlgorithms.C14N10_COMMENTS,
            )
        val transformedProperties =
            fixture.reference(
                attributes = TYPED_ATTRIBUTES,
                text = properties,
                transform = SignatureAlgorithms.C14N10_COMMENTS,
            )
        val both = fixture.document(references = transformedData + transformedProperties)
        fixture
            .authenticate(both)
            .unbound("SIGNED_PROPERTIES_TRANSFORMS", XmlXadesProfileStatus.UNSUPPORTED)
        val onlyData = fixture.document(references = transformedData + typed)
        fixture
            .authenticate(onlyData)
            .unbound("DATA_REFERENCE_TRANSFORMS", XmlXadesProfileStatus.UNSUPPORTED, index = 1)
    }

    @Test
    fun withholdClaimsOnDigestFailure() {
        val xml = fixture.document().replace(oldValue = "text/xml", newValue = "text/plain")
        val prepared = fixture.prepare(xml)
        val checked =
            prepared.verifier.verify(prepared.signature, fixture.der, XmlXadesProfile.CLASSIC_BES)
        val engine = checked.result
        assertEquals(expected = SignatureCheckState.VALID, actual = engine.signatureState)
        assertEquals(
            expected = listOf(SignatureCheckState.VALID, SignatureCheckState.INVALID),
            actual = engine.references.map { it.state },
        )
        assertEquals(expected = SignatureCheckState.INVALID, actual = engine.integrityState)
        val inspection = checked.inspection
        assertEquals(
            expected = XmlXadesProfileStatus.NOT_ASSESSED,
            actual = inspection.assessment.status,
        )
        assertNull(inspection.assessment.reasonCode)
        assertNull(inspection.assessment.signedPropertiesReferenceIndex)
        assertNull(inspection.dataReference)
        assertNull(inspection.claimedSigningTime)
        assertNull(inspection.unsignedProperties)
        assertEquals(
            expected = XmlXadesCertificateBinding.NOT_ASSESSED,
            actual = inspection.certificateBinding,
        )
        assertEquals(expected = ClassicEpesPolicyAssessment.NotAssessed, actual = inspection.policy)
    }
}
