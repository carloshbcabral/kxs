package kotlinxmlsigner.verification.octets

import kotlinx.coroutines.CoroutineDispatcher
import kotlinxmlsigner.XmlCanonicalizer

/**
 * Shared source harness for the predeclared logical-document/encoded matrix. Root must compile and
 * execute this source against the candidate before recording any PASS.
 */
public object CanonicalOctetProbe {
    private const val EXPECTED_OBSERVATION_COUNT = 2_560

    /**
     * Root must supply the actual Android Main dispatcher; source preparation earns no ART credit.
     */
    public suspend fun runOnMain(
        mainDispatcher: CoroutineDispatcher,
    ): OctetObservation = OctetLifecycleControls.mainSafety(mainDispatcher)

    /** Executes the complete declared document/wire/route matrix and retained controls. */
    public suspend fun run(): List<OctetObservation> {
        val observations = ArrayList<OctetObservation>()
        val canonicalizer = XmlCanonicalizer()
        for (document in OctetDocuments.all) {
            for (wire in OctetWire.entries) {
                for (route in OctetRoute.entries) {
                    for (comments in listOf(false, true)) {
                        val id = document.id + "/" + wire + "/" + route + "/comments=" + comments
                        val expected = OctetDocuments.expected(document, route, comments)
                        val encoded = wire.bytes(document.xml)
                        val actual =
                            route.fromBytes(
                                canonicalizer = canonicalizer,
                                xml = encoded,
                                path = document.path,
                                comments = comments,
                                prefixes = document.prefixes,
                            )
                        check(actual.contentEquals(expected.toByteArray(Charsets.UTF_8))) {
                            "Octet golden mismatch: $id"
                        }
                        val old =
                            route.fromString(
                                canonicalizer = canonicalizer,
                                xml = wire.logical(document.xml),
                                path = document.path,
                                comments = comments,
                                prefixes = document.prefixes,
                            )
                        check(actual.contentEquals(old)) { "String/byte drift: $id" }
                        observations.add(OctetObservation(id, actual.decodeToString()))
                    }
                }
            }
        }
        observations.addAll(OctetNegativeControls.run())
        observations.addAll(OctetLifecycleControls.run())
        check(observations.size == EXPECTED_OBSERVATION_COUNT) { "Incomplete octet matrix." }
        check(observations.map { it.id }.distinct().size == observations.size) {
            "Duplicate octet observation identity."
        }
        return observations
    }
}
