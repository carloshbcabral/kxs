package kotlinxmlsigner.qualification.saml

import java.security.KeyPair
import kotlin.time.Instant
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlSamlMetadataEntityCoverage
import kotlinxmlsigner.XmlSamlMetadataEntityRejection
import kotlinxmlsigner.XmlSamlMetadataEntitySelection
import kotlinxmlsigner.XmlSamlMetadataSignatureCreation
import kotlinxmlsigner.XmlSamlMetadataTrust
import kotlinxmlsigner.XmlSamlMetadataVerification
import kotlinxmlsigner.XmlSamlMetadataVerifier
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureCreator

private const val METADATA = "urn:oasis:names:tc:SAML:2.0:metadata"
private const val BASE = "https://metadata.example.test"
private const val UNSIGNED_ENTITY = "$BASE/unsigned"
private const val NESTED_ENTITY = "$BASE/nested"
private const val UNSIGNED_FIXTURE = "unsigned-entity.xml"
private const val LONG_DEADLINE = "2030-01-01T00:00:00Z"
private val entityName = XmlExpandedName(namespaceUri = METADATA, localName = "EntityDescriptor")
private val groupName = XmlExpandedName(namespaceUri = METADATA, localName = "EntitiesDescriptor")
private val beforeExpiry = Instant.parse("2028-12-31T23:59:59Z")
private val nestedExpiry = Instant.parse("2029-01-01T00:00:00Z")
private val longExpiry = Instant.parse(LONG_DEADLINE)

internal suspend fun runGoldenMetadataCases(fixtures: SamlFixtures, report: (String) -> Unit) {
    val trust =
        XmlSamlMetadataTrust.fromCertificates(listOf(fixtures.certificate("metadata-signer.der")))
    val verifier = XmlSamlMetadataVerifier()
    val aggregate =
        verifier.verify(
            xml = fixtures.xml("signed-aggregate.xml"),
            requiredPayload = required(groupName),
            trust = trust,
        )
    check(aggregate.payload != null && aggregate.trustedKeyIndex == 0)
    val nested = selected(aggregate.selectEntity(entityId = NESTED_ENTITY, at = beforeExpiry))
    check(nested.coverage == XmlSamlMetadataEntityCoverage.INHERITED)
    check(nested.coveringDescriptor.elementPath.isEmpty())
    check(nested.entity.observedLocation.elementPath == listOf(1, 0))
    check(nested.validUntil == nestedExpiry)
    report("METADATA_GOLDEN_AGGREGATE_INHERITED")

    expectRejection(
        aggregate.selectEntity(entityId = NESTED_ENTITY, at = nestedExpiry),
        XmlSamlMetadataEntityRejection.EXPIRED,
    )
    val peer = selected(aggregate.selectEntity(entityId = "$BASE/peer", at = nestedExpiry))
    check(peer.validUntil == longExpiry)
    report("METADATA_GOLDEN_EXPIRY_BOUNDARY")

    expectRejection(
        aggregate.selectEntity(entityId = "$BASE/missing", at = beforeExpiry),
        XmlSamlMetadataEntityRejection.NO_MATCH,
    )
    report("METADATA_GOLDEN_UNKNOWN_ENTITY")

    val child =
        verifier.verify(
            xml = fixtures.xml("signed-child.xml"),
            requiredPayload = required(name = entityName, path = listOf(0), parent = groupName),
            trust = trust,
        )
    check(child.payload != null && child.trustedKeyIndex == 0)
    val direct = selected(child.selectEntity(entityId = "$BASE/selected", at = beforeExpiry))
    check(direct.coverage == XmlSamlMetadataEntityCoverage.DIRECT)
    check(direct.coveringDescriptor.elementPath == listOf(0) && direct.validUntil == null)
    expectRejection(
        child.selectEntity(entityId = "$BASE/separate", at = beforeExpiry),
        XmlSamlMetadataEntityRejection.NO_MATCH,
    )
    report("METADATA_GOLDEN_DIRECT_CHILD")

    val unsigned =
        verifier.verify(
            xml = fixtures.xml(UNSIGNED_FIXTURE),
            requiredPayload = required(entityName),
            trust = trust,
        )
    check(unsigned.payload == null && unsigned.trustedKeyIndex == null)
    expectRejection(
        unsigned.selectEntity(entityId = UNSIGNED_ENTITY, at = beforeExpiry),
        XmlSamlMetadataEntityRejection.NO_AUTHENTICATED_DESCRIPTOR,
    )
    report("METADATA_UNSIGNED_NO_ENTITY")
}

internal suspend fun runAuthoredMetadataCases(
    fixtures: SamlFixtures,
    rsa: KeyPair,
    ec: KeyPair,
    report: (String) -> Unit,
) {
    val source = fixtures.xml(UNSIGNED_FIXTURE)
    val rsaVerifier = AuthoredMetadata(rsa, XmlSignatureAlgorithm.RSA_SHA256)
    val ecVerifier = AuthoredMetadata(ec, XmlSignatureAlgorithm.ECDSA_SHA256)
    val direct = rsaVerifier.verifyCreated(xml = source, name = entityName, id = "_unsigned")
    val entity = selected(direct.selectEntity(entityId = UNSIGNED_ENTITY, at = beforeExpiry))
    check(
        entity.coverage == XmlSamlMetadataEntityCoverage.DIRECT && entity.validUntil == longExpiry,
    )
    check(entity.entity.observedLocation.elementPath.isEmpty())
    report("METADATA_RSA_CREATE_VERIFY_SELECT")

    val group = aggregate(id = "_androidAggregate", descriptors = source)
    val verifiedGroup =
        ecVerifier.verifyCreated(xml = group, name = groupName, id = "_androidAggregate")
    val inherited =
        selected(verifiedGroup.selectEntity(entityId = UNSIGNED_ENTITY, at = beforeExpiry))
    check(inherited.coverage == XmlSamlMetadataEntityCoverage.INHERITED)
    check(inherited.coveringDescriptor.elementPath.isEmpty())
    check(inherited.entity.observedLocation.elementPath == listOf(1))
    report("METADATA_ECDSA_CREATE_VERIFY_SELECT")

    val second = source.replace(oldValue = "ID=\"_unsigned\"", newValue = "ID=\"_another\"")
    check(second != source)
    val repeated = aggregate(id = "_duplicates", descriptors = source + second)
    val duplicate = rsaVerifier.verifyCreated(xml = repeated, name = groupName, id = "_duplicates")
    expectRejection(
        duplicate.selectEntity(entityId = UNSIGNED_ENTITY, at = beforeExpiry),
        XmlSamlMetadataEntityRejection.AMBIGUOUS,
    )
    report("METADATA_AMBIGUOUS_ENTITY")

    val localTime = source.replace(oldValue = LONG_DEADLINE, newValue = "2030-01-01T00:00:00")
    check(localTime != source)
    val dated = rsaVerifier.verifyCreated(xml = localTime, name = entityName, id = "_unsigned")
    expectRejection(
        dated.selectEntity(entityId = UNSIGNED_ENTITY, at = beforeExpiry),
        XmlSamlMetadataEntityRejection.INVALID_VALIDITY,
    )
    report("METADATA_INVALID_VALIDITY")
}

private fun aggregate(id: String, descriptors: String): String =
    """<md:EntitiesDescriptor xmlns:md="$METADATA" ID="$id" cacheDuration="PT1H">$descriptors</md:EntitiesDescriptor>"""

private fun selected(
    value: XmlSamlMetadataEntitySelection,
): XmlSamlMetadataEntitySelection.Selected {
    check(value is XmlSamlMetadataEntitySelection.Selected)
    return value
}

private fun expectRejection(
    value: XmlSamlMetadataEntitySelection,
    reason: XmlSamlMetadataEntityRejection,
) {
    check(value is XmlSamlMetadataEntitySelection.Rejected && value.reason == reason)
}

private class AuthoredMetadata(
    private val keys: KeyPair,
    private val algorithm: XmlSignatureAlgorithm,
) {
    private val creator = XmlSignatureCreator()
    private val verifier = XmlSamlMetadataVerifier()

    suspend fun verifyCreated(
        xml: String,
        name: XmlExpandedName,
        id: String,
    ): XmlSamlMetadataVerification {
        val signed =
            creator.createSamlMetadata(
                xml = xml,
                privateKey = keys.private,
                publicKey = keys.public,
                signatureAlgorithm = algorithm,
            )
        check(signed is XmlSamlMetadataSignatureCreation.Created)
        val proof =
            verifier.verify(
                xml = signed.xml,
                requiredPayload = required(name),
                trust = XmlSamlMetadataTrust(listOf(keys.public)),
            )
        verifyExactRoot(
            verification = proof.verification,
            payload = proof.payload,
            trustedKeyIndex = proof.trustedKeyIndex,
            root = name,
            id = id,
        )
        return proof
    }
}
