package kotlinxmlsigner.verification.manifest

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlManifestCreationDefinition
import kotlinxmlsigner.XmlManifestCreationTarget
import kotlinxmlsigner.XmlManifestSignatureCreation
import kotlinxmlsigner.XmlManifestSignatureOptions
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSameDocumentReferenceTarget
import kotlinxmlsigner.XmlSignatureAlgorithm
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureCreator
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.XmlSignatureManifestOptions
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.XmlSignatureRejection
import kotlinxmlsigner.XmlSignatureVerifier

internal suspend fun runManifestCreationCases(): List<String> {
    val rsa =
        KeyPairGenerator.getInstance("RSA")
            .apply { initialize(2048, fixtureRandom("RSA")) }
            .generateKeyPair()
    val ec =
        KeyPairGenerator.getInstance("EC")
            .apply { initialize(ECGenParameterSpec("secp256r1"), fixtureRandom("EC")) }
            .generateKeyPair()
    requirePublicFingerprint(rsa, RSA_FINGERPRINT)
    requirePublicFingerprint(ec, EC_FINGERPRINT)
    val probe = ManifestCreationCases(rsa)
    probe.created(name = "direct", keys = rsa, options = options(direct), childCount = 1)
    probe.created(name = "nested", keys = rsa, options = options(nested), childCount = 2)
    probe.created(
        name = "shared",
        keys = rsa,
        options =
            options(nested + definition(OTHER, manifest(INNER)), rootIds = listOf(OUTER, OTHER)),
        childCount = 4,
    )
    probe.created(
        name = "ecdsa",
        keys = ec,
        options = options(nested, algorithm = XmlSignatureAlgorithm.ECDSA_SHA256),
        childCount = 2,
    )
    probe.rejections()
    probe.generatedIdLimits()
    return probe.completed.toList()
}

private fun fixtureRandom(algorithm: String): SecureRandom =
    // These intentionally reproducible keys belong only to the host coverage fixtures.
    SecureRandom.getInstance("SHA1PRNG", "SUN").apply {
        setSeed(("KotlinXmlSigner Manifest coverage test only " + algorithm).encodeToByteArray())
    }

private fun requirePublicFingerprint(pair: KeyPair, expected: String) {
    val actual = MessageDigest.getInstance("SHA-256").digest(pair.public.encoded).toHexString()
    check(actual == expected) { "Manifest creation fixture key changed." }
}

private class ManifestCreationCases(
    private val rsa: KeyPair,
) {
    val completed = mutableListOf<String>()
    private val creator = XmlSignatureCreator()
    private val verifier = XmlSignatureVerifier()

    suspend fun created(
        name: String,
        keys: KeyPair,
        options: XmlManifestSignatureOptions,
        childCount: Int,
    ) {
        val result = create(keys, options)
        val xml = (result as XmlManifestSignatureCreation.Created).xml
        val verified =
            verifier.verifyWithManifests(
                xml = xml,
                key = keys.public,
                requiredPayload = XmlPayloadRequirement(directLocation),
                manifestOptions = XmlSignatureManifestOptions(idPolicy = ids),
            ) as XmlSignatureChecked
        check(verified.signature == XmlSignatureCheckState.VALID)
        check(verified.integrity == XmlSignatureCheckState.VALID && verified.payload != null)
        check(verified.references.map { it.index } == options.roots.indices.toList())
        check(verified.coverage.witness?.referenceIndex == 0)
        val manifest = checkNotNull(verified.manifest)
        check(manifest.state == XmlSignatureCheckState.VALID && manifest.issue == null)
        check(manifest.references.size == childCount)
        completed.add(name)
    }

    suspend fun rejections() {
        rejected("cycle", options(definitions = listOf(definition(OUTER, manifest(OUTER)))))
        rejected("missing", options(definitions = listOf(definition(OUTER, manifest(INNER)))))
        rejected("duplicate-definition", options(definitions = direct + direct))
        rejected(
            "reserved-id",
            options(definitions = listOf(definition(LEAF, payload(LEAF))), rootIds = listOf(LEAF)),
        )
        rejected(
            name = "unregistered-generated-id",
            options = options(definitions = direct),
            policy = XmlSignatureIdPolicy(),
            xml = XML.replace(oldValue = " Id=", newValue = " xml:id="),
        )
        rejected(
            "depth",
            options(definitions = nested, limits = XmlSignatureManifestLimits(maxDepth = 1)),
            expected = XmlSignatureRejection.VALUE_LIMIT,
        )
        rejected(
            "edge-count",
            options(definitions = nested, limits = XmlSignatureManifestLimits(maxReferences = 1)),
            expected = XmlSignatureRejection.REFERENCE_COUNT_LIMIT,
        )
    }

    suspend fun generatedIdLimits() {
        val options =
            options(
                definitions = listOf(definition(OVERSIZE_ID, payload(LEAF))),
                rootIds = listOf(OVERSIZE_ID),
            )
        val uri =
            generatedIdFailure(
                options,
                XmlSignatureReferenceLimits(maxUriUtf8Bytes = OVERSIZE_ID.length),
            )
        check(
            uri is XmlSignatureFailure.Reference &&
                uri.reason == XmlSignatureReferenceRejection.REFERENCE_LIMIT,
        )
        completed.add("generated-uri-prefix-limit")
        val id =
            generatedIdFailure(
                options,
                XmlSignatureReferenceLimits(maxIdValueUtf8Bytes = OVERSIZE_ID.length - 1),
            )
        check(id is XmlSignatureFailure.Signature && id.reason == XmlSignatureRejection.VALUE_LIMIT)
        completed.add("generated-id-value-limit")
    }

    private suspend fun generatedIdFailure(
        options: XmlManifestSignatureOptions,
        referenceLimits: XmlSignatureReferenceLimits,
    ): XmlSignatureFailure {
        val bounded = XmlSignatureCreator(referenceLimits = referenceLimits)
        val result =
            bounded.createWithManifests(
                xml = XML,
                privateKey = rsa.private,
                publicKey = rsa.public,
                options = options,
                idPolicy = ids,
            )
        return (result as XmlManifestSignatureCreation.Rejected).failure
    }

    private suspend fun rejected(
        name: String,
        options: XmlManifestSignatureOptions,
        policy: XmlSignatureIdPolicy = ids,
        expected: XmlSignatureRejection = XmlSignatureRejection.UNSUPPORTED_MANIFEST,
        xml: String = XML,
    ) {
        val result =
            create(keys = rsa, options = options, policy = policy, xml = xml)
                as XmlManifestSignatureCreation.Rejected
        val failure = result.failure
        check(failure is XmlSignatureFailure.Signature && failure.reason == expected) {
            "Unexpected rejection for " + name
        }
        completed.add(name)
    }

    private suspend fun create(
        keys: KeyPair,
        options: XmlManifestSignatureOptions,
        policy: XmlSignatureIdPolicy = ids,
        xml: String = XML,
    ): XmlManifestSignatureCreation =
        creator.createWithManifests(
            xml = xml,
            privateKey = keys.private,
            publicKey = keys.public,
            options = options,
            idPolicy = policy,
        )
}

private fun options(
    definitions: List<XmlManifestCreationDefinition>,
    rootIds: List<String> = listOf(OUTER),
    algorithm: XmlSignatureAlgorithm = XmlSignatureAlgorithm.RSA_SHA256,
    limits: XmlSignatureManifestLimits = XmlSignatureManifestLimits(),
): XmlManifestSignatureOptions =
    XmlManifestSignatureOptions(
        payloads =
            listOf(
                XmlSameDocumentReferenceTarget("#$PRIMARY", directLocation),
                XmlSameDocumentReferenceTarget("#$LEAF", location(index = 1, name = "leaf")),
            ),
        roots = listOf(payload(PRIMARY)) + rootIds.map(::manifest),
        manifests = definitions,
        signatureAlgorithm = algorithm,
        manifestLimits = limits,
    )

private fun location(index: Int, name: String): XmlElementLocation =
    XmlElementLocation(
        elementPath = listOf(index),
        expectedName = XmlExpandedName(namespaceUri = NS, localName = name),
        expectedParentName = XmlExpandedName(namespaceUri = NS, localName = "sample"),
    )

private fun definition(
    id: String,
    target: XmlManifestCreationTarget,
): XmlManifestCreationDefinition = XmlManifestCreationDefinition(id, listOf(target))

private fun manifest(id: String): XmlManifestCreationTarget = XmlManifestCreationTarget.Manifest(id)

private fun payload(id: String): XmlManifestCreationTarget = XmlManifestCreationTarget.Payload(id)

private const val NS = "urn:kxs:manifest:fixture"
private const val PRIMARY = "primary"
private const val LEAF = "secondary"
private const val OUTER = "outer"
private const val INNER = "inner"
private const val OTHER = "another"
private const val OVERSIZE_ID = "oversizeManifestIdentifier"
private const val RSA_FINGERPRINT =
    "884a74443fab541fd3bacb49878bbc1c787ba5d31453811681e2a82cb4462457"
private const val EC_FINGERPRINT =
    "37cbd38a226100d4106d0c338bb6a19d35aa684b8002a0339a8c9bc6ae79208b"
private const val XML =
    """<sample xmlns="urn:kxs:manifest:fixture" xmlns:other="urn:kxs:additional" xml:lang="en"><direct Id="primary">direct content</direct><leaf Id="secondary">manifest content</leaf></sample>"""
private val ids = XmlSignatureIdPolicy(listOf(XmlExpandedName(namespaceUri = "", localName = "Id")))
private val directLocation = location(index = 0, name = "direct")
private val direct = listOf(definition(OUTER, payload(LEAF)))
private val nested = listOf(definition(OUTER, manifest(INNER)), definition(INNER, payload(LEAF)))
