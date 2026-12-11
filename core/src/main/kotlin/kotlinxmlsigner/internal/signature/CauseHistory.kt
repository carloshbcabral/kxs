package kotlinxmlsigner.internal.signature

/** Only for short, bounded cause chains. Throwable equality and hashing may run provider code. */
internal class CauseHistory(private val limit: Int) {
    private val seen = ArrayList<Throwable>()

    fun enter(failure: Throwable): Boolean {
        if (seen.size >= limit || seen.any { it === failure }) return false
        seen.add(failure)
        return true
    }
}
