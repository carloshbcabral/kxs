package kotlinxmlsigner.internal.xades

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlinxmlsigner.XmlXadesCertificateBinding
import kotlinxmlsigner.XmlXadesProfile
import kotlinxmlsigner.XmlXadesProfileStatus

private const val MIME_FIELD = "<x:MimeType>text/xml</x:MimeType>"
private const val FORMAT_FIELD =
    """<x:DataObjectFormat ObjectReference="#r">$MIME_FIELD</x:DataObjectFormat>"""
private const val CONTAINER =
    "<x:SignedDataObjectProperties>$FORMAT_FIELD</x:SignedDataObjectProperties>"
private const val CARDINALITY = "DATA_OBJECT_FORMAT_CARDINALITY"
private const val ORDER = "PROPERTY_CARDINALITY_OR_ORDER"
private const val OPTIONS = "OPTIONAL_DATA_FORMAT_FIELDS"
private const val ENCODING = "<x:Encoding>urn:example:encoding</x:Encoding>"
private const val DESCRIPTION_SIZE = 1024
private const val SCHEMA = """xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance""""

internal class ProfileMetadataTest {
    private val fixture = SignedProfileFixture()
    private val classic = XmlXadesProfile.CLASSIC_BES
    private val baseline = XmlXadesProfile.BASELINE_B_B
    private val properties = fixture.properties(classic)

    @Test
    fun compareAbsentAndEmptyFormats() {
        for (profile in listOf(classic, baseline)) {
            val signed = fixture.properties(profile)
            val absent =
                fixture.authenticate(
                    fixture.document(signed.replace(oldValue = CONTAINER, newValue = "")),
                    profile,
                )
            val empty =
                fixture.authenticate(
                    fixture.document(signed.replace(oldValue = FORMAT_FIELD, newValue = "")),
                    profile,
                )
            if (profile == classic) {
                absent.metadata(XmlXadesProfileStatus.CONFORMS, null)
                empty.metadata(XmlXadesProfileStatus.CONFORMS, null)
            } else {
                absent.metadata(
                    XmlXadesProfileStatus.REJECTED,
                    "BASELINE_DATA_OBJECT_FORMAT_MISSING",
                )
                empty.metadata(XmlXadesProfileStatus.REJECTED, CARDINALITY)
            }
        }
    }

    @Test
    fun rejectExtraDataProperties() {
        val duplicate =
            properties.replace(oldValue = FORMAT_FIELD, newValue = FORMAT_FIELD + FORMAT_FIELD)
        val extra =
            properties.replace(
                oldValue = FORMAT_FIELD,
                newValue = "$FORMAT_FIELD<x:Other></x:Other>",
            )
        fixture
            .authenticate(fixture.document(duplicate))
            .metadata(XmlXadesProfileStatus.REJECTED, CARDINALITY)
        fixture
            .authenticate(fixture.document(extra))
            .metadata(XmlXadesProfileStatus.UNSUPPORTED, "OTHER_DATA_OBJECT_PROPERTIES")
    }

    @Test
    fun requireReferenceId() {
        val signed =
            properties.replace(
                oldValue = """ObjectReference="#r"""",
                newValue = """ObjectReference="#p"""",
            )
        val anonymous =
            fixture.reference("""URI="#p"""") +
                fixture.reference(attributes = TYPED_ATTRIBUTES, text = signed)
        val xml = fixture.document(properties = signed, references = anonymous)
        fixture
            .authenticate(xml)
            .metadata(XmlXadesProfileStatus.REJECTED, "DATA_REFERENCE_ID_MISSING")
        fixture
            .authenticate(fixture.document(signed))
            .metadata(XmlXadesProfileStatus.REJECTED, "DATA_OBJECT_REFERENCE_MISMATCH")
    }

    @Test
    fun rejectDeprecatedFields() {
        for (field in listOf("SignerRole", "SignatureProductionPlace")) {
            val signed = fixture.properties(choice = baseline, policy = "<x:$field></x:$field>")
            val checked = fixture.authenticate(fixture.document(signed), baseline)
            checked.outcome(XmlXadesProfileStatus.REJECTED, "BASELINE_DEPRECATED_PROPERTY")
            assertEquals(
                expected = 0,
                actual = assertNotNull(checked.inspection.dataReference).index,
            )
            assertEquals(
                expected = XmlXadesCertificateBinding.NOT_ASSESSED,
                actual = checked.inspection.certificateBinding,
            )
            assertNull(checked.inspection.claimedSigningTime)
        }
    }

    @Test
    fun checkContainerOrderFirst() {
        val duplicateTimes =
            fixture.properties(
                classic,
                claims =
                    ProfileClaims(
                        signingTimes = listOf(FIXTURE_SIGNING_TIME, FIXTURE_SIGNING_TIME),
                    ),
            )
        val duplicateContainers =
            properties.replace(oldValue = CONTAINER, newValue = CONTAINER + CONTAINER)
        for (signed in listOf(duplicateTimes, duplicateContainers)) {
            val checked = fixture.authenticate(fixture.document(signed))
            checked.outcome(XmlXadesProfileStatus.REJECTED, ORDER)
            assertNull(checked.inspection.claimedSigningTime)
            assertEquals(
                expected = XmlXadesCertificateBinding.NOT_ASSESSED,
                actual = checked.inspection.certificateBinding,
            )
            // Read the isolated field on the same verified tree, without claiming profile
            // conformance.
            val parts =
                ProfileSemanticBinding(checked.tree)
                    .locate(checked.engine, classic, XadesUnsignedScope.BASE_ONLY)
            val reader = ProfileSemanticProperties(checked.tree)
            val failure =
                assertFailsWith<ProfileSemanticFailure> {
                    if (signed == duplicateTimes) {
                        val signature =
                            checked.tree.one(parts.properties, "SignedSignatureProperties")
                        val _ = reader.signingTime(signature, classic)
                    } else {
                        reader.dataObjects(parts, classic)
                    }
                }
            val reason =
                if (signed == duplicateTimes) {
                    "SIGNING_TIME_CARDINALITY"
                } else {
                    "DATA_OBJECT_PROPERTIES_CARDINALITY"
                }
            assertEquals(expected = XmlXadesProfileStatus.REJECTED, actual = failure.status)
            assertEquals(expected = reason, actual = failure.code)
        }
    }

    @Test
    fun requireFormatBeforeOptions() {
        fields("<x:Description>sample</x:Description>")
            .metadata(XmlXadesProfileStatus.CONFORMS, null)
        fields("<x:ObjectIdentifier></x:ObjectIdentifier>")
            .metadata(XmlXadesProfileStatus.UNSUPPORTED, OPTIONS)
        fields(ENCODING)
            .metadata(XmlXadesProfileStatus.REJECTED, "DATA_OBJECT_FORMAT_DESCRIPTION_MISSING")
        fields(MIME_FIELD + ENCODING).metadata(XmlXadesProfileStatus.UNSUPPORTED, OPTIONS)
        fields("<x:MimeType> </x:MimeType>$ENCODING")
            .metadata(XmlXadesProfileStatus.REJECTED, "EMPTY_MIME_TYPE")
    }

    @Test
    fun countDescriptionUtf16Units() {
        val boundary = "a".repeat(DESCRIPTION_SIZE - 2) + "\uD83D\uDE00"
        fields("<x:Description><?note ok?>$boundary</x:Description>")
            .metadata(XmlXadesProfileStatus.CONFORMS, null)
        fields("<x:Description>$boundary!</x:Description>")
            .metadata(XmlXadesProfileStatus.UNSUPPORTED, "DESCRIPTION_LOCAL_LIMIT")
        fields("<x:Description> </x:Description>")
            .metadata(XmlXadesProfileStatus.UNSUPPORTED, "DESCRIPTION_BLANK_OUTSIDE_SUBSET")
    }

    @Test
    fun checkDescriptionGrammar() {
        val hint = """<x:Description $SCHEMA xsi:type="text">sample</x:Description>"""
        fields(hint)
            .metadata(
                XmlXadesProfileStatus.UNSUPPORTED,
                "DESCRIPTION_QUALIFIED_ATTRIBUTE_OUTSIDE_SUBSET",
            )
        val cases =
            listOf(
                """<x:Description $SCHEMA xsi:nil="false">sample</x:Description>""",
                """<x:Description lang="pt">sample</x:Description>""",
                "<x:Description><x:Other></x:Other></x:Description>",
            )
        for (markup in cases) {
            fields(markup).metadata(XmlXadesProfileStatus.REJECTED, "PROPERTY_GRAMMAR")
        }
    }

    @Test
    fun distinguishForeignFields() {
        fields("<MimeType>text/xml</MimeType>")
            .metadata(XmlXadesProfileStatus.REJECTED, "PROPERTY_NAMESPACE")
        for (extra in listOf("<x:Extra></x:Extra>", "<Extra></Extra>")) {
            fields(extra)
                .metadata(XmlXadesProfileStatus.UNSUPPORTED, "PROPERTY_OUTSIDE_MINIMAL_CONTRACT")
        }
    }

    private fun fields(markup: String): AuthenticatedProfile =
        fixture.authenticate(
            fixture.document(properties.replace(oldValue = MIME_FIELD, newValue = markup)),
        )
}
