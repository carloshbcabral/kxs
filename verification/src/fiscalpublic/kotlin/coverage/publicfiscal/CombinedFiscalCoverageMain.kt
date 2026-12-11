package coverage.publicfiscal

/** Runs the existing fiscal callers in the required transcript order. */
public object CombinedFiscalCoverageMain {
    /** Executes the legacy cases and then the public API cases. */
    @JvmStatic
    public fun main(args: Array<String>) {
        val legacy = Class.forName("kotlinxmlsigner.internal.fiscal.FiscalCoverageMain")
        legacy.getMethod("main", Array<String>::class.java).invoke(null, args)
        PublicFiscalCoverageMain.main(args)
    }
}
