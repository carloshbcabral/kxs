package kotlinxmlsigner.verification

import kotlinx.coroutines.runBlocking

/** Blocking belongs only to this development harness entry point. */
public fun main(): Unit = runBlocking {
    val report = runCanonicalDocumentProbe()
    System.out.println(report)
    check(report.startsWith("""{"completed":true,"allPassed":true,""")) {
        "Canonical document corpus has failed or unsupported required cases."
    }
}
