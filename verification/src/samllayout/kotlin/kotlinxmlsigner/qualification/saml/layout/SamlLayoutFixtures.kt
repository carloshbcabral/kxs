package kotlinxmlsigner.qualification.saml.layout

import kotlinxmlsigner.XmlExpandedName

private const val EXTENSIONS_LOCAL = "Extensions"
private const val ENTITY_LOCAL = "EntityDescriptor"
private const val PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol"
private const val ASSERTION_NS = "urn:oasis:names:tc:SAML:2.0:assertion"
private const val METADATA = "urn:oasis:names:tc:SAML:2.0:metadata"
private const val SIGNATURE = "http://www.w3.org/2000/09/xmldsig#"
private const val FIXTURE_NS = "urn:example:organization"
private const val ISSUE = "IssueInstant=\"2030-01-01T12:00:00Z\""
private const val ISSUER = "<s:Issuer>https://issuer.example.test</s:Issuer>"
private const val CODE = "<p:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/>"
private const val STATUS = "<p:Status>$CODE</p:Status>"
private const val EXTENSIONS = "<p:Extensions><f:Delivery>Routine</f:Delivery></p:Extensions>"
private const val METADATA_EXTENSIONS =
    "<m:Extensions><f:Channel>Routine</f:Channel></m:Extensions>"
private const val ROLE = "<m:IDPSSODescriptor protocolSupportEnumeration=\"$PROTOCOL\"/>"
private const val CACHE = "cacheDuration=\"PT30M\""
private const val ENTITY_ID = "entityID=\"https://issuer.example.test/one\""
private const val VALID = "validUntil=\"2030-01-02T00:00:00Z\""
internal val signatureName = XmlExpandedName(namespaceUri = SIGNATURE, localName = "Signature")

internal enum class Profile(val nameOfRoot: XmlExpandedName) {
    RESPONSE(XmlExpandedName(namespaceUri = PROTOCOL, localName = "Response")),
    ASSERTION(XmlExpandedName(namespaceUri = ASSERTION_NS, localName = "Assertion")),
    ENTITY(XmlExpandedName(namespaceUri = METADATA, localName = ENTITY_LOCAL)),
    GROUP(XmlExpandedName(namespaceUri = METADATA, localName = "EntitiesDescriptor")),
}

internal data class Fixture(
    val id: String,
    val profile: Profile,
    val xml: String,
    val signedChildren: List<XmlExpandedName>?,
)

internal fun fixtures(): List<Fixture> =
    responseFixtures() + assertionFixtures() + metadataFixtures()

private fun responseFixtures(): List<Fixture> =
    listOf(
        Fixture(
            id = "SL001",
            profile = Profile.RESPONSE,
            xml = response(id = "SL001", content = EXTENSIONS + STATUS),
            signedChildren =
                listOf(
                    signatureName,
                    XmlExpandedName(namespaceUri = PROTOCOL, localName = EXTENSIONS_LOCAL),
                    XmlExpandedName(namespaceUri = PROTOCOL, localName = "Status"),
                ),
        ),
        Fixture(
            id = "SL002",
            profile = Profile.RESPONSE,
            xml =
                response(
                    id = "SL002",
                    content = ISSUER + EXTENSIONS + STATUS + "<s:EncryptedAssertion/>",
                ),
            signedChildren =
                listOf(
                    XmlExpandedName(namespaceUri = ASSERTION_NS, localName = "Issuer"),
                    signatureName,
                    XmlExpandedName(namespaceUri = PROTOCOL, localName = EXTENSIONS_LOCAL),
                    XmlExpandedName(namespaceUri = PROTOCOL, localName = "Status"),
                    XmlExpandedName(namespaceUri = ASSERTION_NS, localName = "EncryptedAssertion"),
                ),
        ),
        Fixture(
            id = "SL003",
            profile = Profile.RESPONSE,
            xml = response(id = "SL003", content = ISSUER + EXTENSIONS),
            signedChildren = null,
        ),
        Fixture(
            id = "SL004",
            profile = Profile.RESPONSE,
            xml = response(id = "SL004", content = "<p:Status><p:StatusCode/></p:Status>"),
            signedChildren = null,
        ),
        Fixture(
            id = "SL005",
            profile = Profile.RESPONSE,
            xml = response(id = "SL005", content = STATUS, issue = ""),
            signedChildren = null,
        ),
    )

private fun assertionFixtures(): List<Fixture> =
    listOf(
        Fixture(
            id = "SL006",
            profile = Profile.ASSERTION,
            xml =
                assertion(
                    id = "SL006",
                    content = "<!-- identity -->$ISSUER<s:Subject/><s:Conditions/>",
                ),
            signedChildren =
                listOf(
                    XmlExpandedName(namespaceUri = ASSERTION_NS, localName = "Issuer"),
                    signatureName,
                    XmlExpandedName(namespaceUri = ASSERTION_NS, localName = "Subject"),
                    XmlExpandedName(namespaceUri = ASSERTION_NS, localName = "Conditions"),
                ),
        ),
        Fixture(
            id = "SL007",
            profile = Profile.ASSERTION,
            xml = assertion(id = "SL007", content = "<s:Subject/>"),
            signedChildren = null,
        ),
    )

private fun metadataFixtures(): List<Fixture> =
    listOf(
        Fixture(
            id = "SL008",
            profile = Profile.ENTITY,
            xml =
                metadata(
                    id = "SL008",
                    name = ENTITY_LOCAL,
                    attributes = "$ENTITY_ID $CACHE",
                    content = METADATA_EXTENSIONS + ROLE,
                ),
            signedChildren =
                listOf(
                    signatureName,
                    XmlExpandedName(namespaceUri = METADATA, localName = EXTENSIONS_LOCAL),
                    XmlExpandedName(namespaceUri = METADATA, localName = "IDPSSODescriptor"),
                ),
        ),
        groupedMetadataFixture(),
        Fixture(
            id = "SL010",
            profile = Profile.ENTITY,
            xml =
                metadata(id = "SL010", name = ENTITY_LOCAL, attributes = ENTITY_ID, content = ROLE),
            signedChildren = null,
        ),
        Fixture(
            id = "SL011",
            profile = Profile.ENTITY,
            xml = metadata(id = "SL011", name = ENTITY_LOCAL, attributes = CACHE, content = ROLE),
            signedChildren = null,
        ),
        Fixture(
            id = "SL012",
            profile = Profile.ENTITY,
            xml =
                metadata(
                    id = "SL012",
                    name = ENTITY_LOCAL,
                    attributes = "$ENTITY_ID $CACHE",
                    content = METADATA_EXTENSIONS,
                ),
            signedChildren = null,
        ),
    )

private fun groupedMetadataFixture(): Fixture =
    Fixture(
        id = "SL009",
        profile = Profile.GROUP,
        xml =
            metadata(
                id = "SL009",
                name = "EntitiesDescriptor",
                attributes = CACHE,
                content =
                    METADATA_EXTENSIONS +
                        metadata(
                            id = "_member",
                            name = ENTITY_LOCAL,
                            attributes = "$ENTITY_ID $VALID",
                            content = ROLE,
                        ),
            ),
        signedChildren =
            listOf(
                signatureName,
                XmlExpandedName(namespaceUri = METADATA, localName = EXTENSIONS_LOCAL),
                XmlExpandedName(namespaceUri = METADATA, localName = ENTITY_LOCAL),
            ),
    )

private fun response(id: String, content: String, issue: String = ISSUE): String =
    """<p:Response xmlns:p="$PROTOCOL" xmlns:s="$ASSERTION_NS" xmlns:f="$FIXTURE_NS" ID="$id" Version="2.0" $issue>$content</p:Response>"""

private fun assertion(id: String, content: String): String =
    """<s:Assertion xmlns:s="$ASSERTION_NS" ID="$id" Version="2.0" $ISSUE>$content</s:Assertion>"""

private fun metadata(id: String, name: String, attributes: String, content: String): String =
    """<m:$name xmlns:m="$METADATA" xmlns:f="$FIXTURE_NS" ID="$id" $attributes>$content</m:$name>"""
