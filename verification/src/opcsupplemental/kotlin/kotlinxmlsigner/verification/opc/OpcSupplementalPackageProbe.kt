package kotlinxmlsigner.verification.opc

import java.io.File
import kotlinxmlsigner.verification.opc.archive.runArchiveAdmission
import kotlinxmlsigner.verification.opc.media.runMediaAdmission
import kotlinxmlsigner.verification.opc.selection.runSigningSelection

internal object OpcSupplementalPackageProbe {
    @JvmStatic
    fun main(arguments: Array<String>) {
        OpcExpandedPackageProbe.main(arguments)
        val root = File(arguments.single())
        runArchiveAdmission(File(root, "archive"))
        runMediaAdmission(File(root, "media"))
        runSigningSelection(File(root, "selection"))
    }
}
