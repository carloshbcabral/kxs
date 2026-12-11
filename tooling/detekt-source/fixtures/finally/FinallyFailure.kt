package kotlinxmlsigner.lab.analysis

fun interruptedResult(): Int {
    try {
        return 1
    } finally {
        throw IllegalStateException("Synthetic analysis fault")
    }
}
