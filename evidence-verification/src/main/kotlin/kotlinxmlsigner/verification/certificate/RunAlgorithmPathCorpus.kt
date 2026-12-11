package kotlinxmlsigner.verification.certificate

import kotlinx.coroutines.runBlocking

private const val ALGORITHM_MEMBER_COUNT = 36
private const val ALGORITHM_MEMBER_LIMIT = 16_384

internal object RunAlgorithmPathCorpus {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        if (arguments.contentEquals(arrayOf("--case-manifest"))) {
            System.out.print(AlgorithmPathCases.manifest())
        } else {
            runPublicPathCorpus(
                arguments = arguments,
                memberCount = ALGORITHM_MEMBER_COUNT,
                memberLimit = ALGORITHM_MEMBER_LIMIT,
                run = ::runOfflinePathAlgorithmProbe,
            )
        }
    }
}
