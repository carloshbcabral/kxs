package kotlinxmlsigner.verification.certificate

import kotlinx.coroutines.runBlocking

private const val HARDENING_MEMBER_COUNT = 22
private const val HARDENING_MEMBER_LIMIT = 16_384

internal object RunHardeningPathCorpus {
    @JvmStatic
    fun main(arguments: Array<String>): Unit = runBlocking {
        if (arguments.contentEquals(arrayOf("--case-manifest"))) {
            System.out.println(
                HardeningPathCases.all().joinToString("\n") { case ->
                    listOf(
                            case.id,
                            case.signer,
                            case.anchor,
                            "2026-06-01T00:00:00Z",
                            case.expected.name,
                            "NEX",
                        )
                        .joinToString("\t")
                },
            )
        } else {
            runPublicPathCorpus(
                arguments = arguments,
                memberCount = HARDENING_MEMBER_COUNT,
                memberLimit = HARDENING_MEMBER_LIMIT,
                run = ::runOfflinePathHardeningProbe,
            )
        }
    }
}
