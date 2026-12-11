package kotlinxmlsigner.verification.manifest

import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadCoverageState
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureCheckState
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureFailure
import kotlinxmlsigner.XmlSignatureIdPolicy
import kotlinxmlsigner.XmlSignatureManifestLimits
import kotlinxmlsigner.XmlSignatureManifestOptions
import kotlinxmlsigner.XmlSignatureManifestRejection
import kotlinxmlsigner.XmlSignatureReferenceLimits
import kotlinxmlsigner.XmlSignatureReferenceRejection
import kotlinxmlsigner.XmlSignatureVerifier

internal suspend fun manifestCases(open: (String) -> ByteArray): List<String> {
    val keyBytes = open("signer.spki")
    val key = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(keyBytes))
    val probe = ManifestCandidateProbe(open, key)
    probe.checkIndependentCorpus()
    probe.checkTraversalLimits()
    probe.checkWitnessAndDirectFailure()
    probe.checkSharedSelectionBudget()
    return probe.observations()
}

private class ManifestCandidateProbe(
    private val open: (String) -> ByteArray,
    private val key: PublicKey,
) {
    private val seen = mutableListOf<String>()
    private val verifier = XmlSignatureVerifier()

    private val policy =
        XmlSignatureIdPolicy(
            registrations = listOf(XmlExpandedName(namespaceUri = "", localName = "Id")),
        )

    fun observations(): List<String> = seen.toList()

    private fun pass(name: String) {
        seen.add(name)
    }

    suspend fun checkIndependentCorpus() {
        for (name in listOf(TYPED, "untyped", NESTED)) {
            checkOriginal(name)
            checkChangedLeaf(name)
        }
    }

    private suspend fun checkOriginal(name: String) {
        val expectedPaths = if (name == NESTED) nestedPaths else singlePath
        val original = verify(read(name))
        assertDirectValid(original)
        val manifest = checkNotNull(original.manifest)
        check(manifest.state == XmlSignatureCheckState.VALID && manifest.issue == null)
        check(manifest.references.map { it.path } == expectedPaths)
        check(manifest.references.all { it.state == XmlSignatureCheckState.VALID })
        check(original.coverage.state == XmlPayloadCoverageState.MATCH && original.payload != null)
        pass(name)
    }

    private suspend fun checkChangedLeaf(name: String) {
        val expectedPaths = if (name == NESTED) nestedPaths else singlePath
        val changed = verify(read("$name-leaf-changed"))
        assertDirectValid(changed)
        val manifest = checkNotNull(changed.manifest)
        check(manifest.state == XmlSignatureCheckState.INVALID && manifest.issue == null)
        check(manifest.references.map { it.path } == expectedPaths)
        check(manifest.references.last().state == XmlSignatureCheckState.INVALID)
        check(
            changed.payload == null &&
                changed.coverage.state == XmlPayloadCoverageState.NOT_EVALUATED,
        )
        pass("$name-leaf-changed")
    }

    suspend fun checkTraversalLimits() {
        val xml = read(NESTED)
        val depth = verify(xml, limits = XmlSignatureManifestLimits(maxDepth = 1))
        assertLimit(depth, XmlSignatureManifestRejection.DEPTH_LIMIT, nestedPaths.first())
        pass("depth-limit")
        val count = verify(xml, limits = XmlSignatureManifestLimits(maxReferences = 1))
        assertLimit(count, XmlSignatureManifestRejection.REFERENCE_COUNT_LIMIT, nestedPaths.last())
        pass("reference-limit")
    }

    suspend fun checkWitnessAndDirectFailure() {
        val xml = read(TYPED)
        val leaf = requirement(index = 1, name = "leaf", witness = 1)
        val indirect = verify(xml, payload = leaf)
        assertDirectValid(indirect)
        check(indirect.manifest?.state == XmlSignatureCheckState.VALID)
        check(indirect.payload == null && indirect.coverage.state != XmlPayloadCoverageState.MATCH)
        pass("manifest-does-not-issue-transitive-witness")

        val changed = xml.replace(oldValue = "direct content", newValue = "altered direct content")
        check(changed != xml)
        val directFailure = verify(changed)
        check(directFailure.signature == XmlSignatureCheckState.VALID)
        check(directFailure.integrity == XmlSignatureCheckState.INVALID)
        check(directFailure.payload == null)
        val unloaded = checkNotNull(directFailure.manifest)
        check(
            unloaded.state == XmlSignatureCheckState.NOT_EVALUATED && unloaded.references.isEmpty(),
        )
        pass("failed-direct-digest-prevents-manifest-traversal")
    }

    suspend fun checkSharedSelectionBudget() {
        val checked =
            XmlSignatureVerifier(
                    referenceLimits =
                        XmlSignatureReferenceLimits(maxSelectionVisits = BOUNDARY_VISITS),
                )
                .verifyWithManifests(
                    xml = read(TYPED),
                    key = key,
                    requiredPayload = requirement(index = 0, name = "direct", witness = 0),
                    manifestOptions = XmlSignatureManifestOptions(idPolicy = policy),
                ) as XmlSignatureChecked
        assertDirectValid(checked)
        val manifest = checkNotNull(checked.manifest)
        val issue = checkNotNull(manifest.issue)
        check(manifest.state == XmlSignatureCheckState.NOT_EVALUATED && checked.payload == null)
        val failure = checkNotNull(issue.failure)
        check(
            failure is XmlSignatureFailure.Reference &&
                failure.reason == XmlSignatureReferenceRejection.SELECTION_LIMIT,
        )
        pass("shared-selection-budget")
    }

    private fun read(name: String): String = open("$name.xml").decodeToString()

    private suspend fun verify(
        xml: String,
        limits: XmlSignatureManifestLimits = XmlSignatureManifestLimits(),
        payload: XmlPayloadRequirement = requirement(index = 0, name = "direct", witness = 0),
    ): XmlSignatureChecked =
        verifier.verifyWithManifests(
            xml = xml,
            key = key,
            requiredPayload = payload,
            manifestOptions = XmlSignatureManifestOptions(idPolicy = policy, limits = limits),
        ) as XmlSignatureChecked
}

private fun requirement(index: Int, name: String, witness: Int): XmlPayloadRequirement =
    XmlPayloadRequirement(
        location =
            XmlElementLocation(
                elementPath = listOf(index),
                expectedName = XmlExpandedName(namespaceUri = "", localName = name),
                expectedParentName = XmlExpandedName(namespaceUri = "", localName = "sample"),
            ),
        referenceIndex = witness,
    )

private fun assertLimit(
    checked: XmlSignatureChecked,
    reason: XmlSignatureManifestRejection,
    path: List<Int>,
) {
    assertDirectValid(checked)
    val manifest = checkNotNull(checked.manifest)
    val issue = checkNotNull(manifest.issue)
    check(manifest.state == XmlSignatureCheckState.NOT_EVALUATED && checked.payload == null)
    check(issue.rejection == reason && issue.path == path)
}

private fun assertDirectValid(checked: XmlSignatureChecked) {
    check(checked.signature == XmlSignatureCheckState.VALID)
    check(checked.integrity == XmlSignatureCheckState.VALID)
    check(checked.references.map { it.index } == listOf(0, 1))
    check(checked.references.all { it.state == XmlSignatureCheckState.VALID })
}

private const val BOUNDARY_VISITS = 1_153
private const val TYPED = "typed"
private const val NESTED = "nested"

private val singlePath = listOf(listOf(1, 0))
private val nestedPaths = listOf(listOf(1, 0), listOf(1, 0, 0))
