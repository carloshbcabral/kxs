package kotlinxmlsigner.privatefixtures.multireference

import kotlinxmlsigner.XmlSignatureLimits

internal class MultiTopologyGuardCases(private val guard: MultiGuardRunner) {
    suspend fun run(): Unit {
        guard.reject(
            id = "C01",
            expected = "SIGNATURE.REFERENCE_COUNT_LIMIT",
            configuration = MultiGuardConfiguration(targets = emptyList()),
        )
        val seventeen =
            (0..MultiTotals.OVER_LIMIT_TARGET_INDEX).map {
                multiTarget("T" + it.toString().padStart(2, '0'))
            }
        guard.reject(
            id = "C02",
            expected = "SIGNATURE.REFERENCE_COUNT_LIMIT",
            configuration =
                MultiGuardConfiguration(
                    asset = "assets/flat17.xml",
                    targets = seventeen,
                    maximumTargets = MultiTotals.OVER_LIMIT_TARGETS,
                ),
        )
        guard.reject(
            id = "C03",
            expected = "SIGNATURE.TRANSFORM_COUNT_LIMIT",
            configuration =
                MultiGuardConfiguration(limits = XmlSignatureLimits(maxTransformsPerReference = 0)),
        )
        guard.reject(
            id = "C04",
            expected = "SIGNATURE.VALUE_LIMIT",
            configuration =
                MultiGuardConfiguration(
                    limits = XmlSignatureLimits(maxDigestLexicalCharacters = 43),
                ),
        )
        guard.reject(
            id = "C05",
            expected = MULTI_REFERENCE_UNSUPPORTED,
            configuration =
                MultiGuardConfiguration(targets = listOf(multiTarget("A"), multiTarget("A"))),
        )
        guard.reject(
            id = "C06",
            expected = MULTI_REFERENCE_UNSUPPORTED,
            configuration =
                MultiGuardConfiguration(targets = listOf(multiTarget("A"), multiTarget("D"))),
        )
        guard.reject(
            id = "C07",
            expected = MULTI_REFERENCE_UNSUPPORTED,
            configuration =
                MultiGuardConfiguration(targets = listOf(multiTarget("D"), multiTarget("A"))),
        )
        guard.reject(
            id = "C08",
            expected = MULTI_REFERENCE_UNSUPPORTED,
            configuration = MultiGuardConfiguration(targets = listOf(multiTarget("R"))),
        )
    }
}
