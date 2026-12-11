package kotlinxmlsigner.verification

import kotlinxmlsigner.internal.reference.XmlReferenceLimits
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.reference.XmlReferenceText
import kotlinxmlsigner.internal.reference.XmlSelectionWork
import kotlinxmlsigner.internal.reference.XmlSnapshot

internal object XmlSelectionBoundaryProbeOperations {
    fun execute(vector: XmlSelectionBoundaryVector, checkpoint: () -> Unit): Unit {
        when (vector.kind) {
            XmlSelectionBoundaryKind.CONFIG -> XmlSelectionBoundaryProbeWork.configuration(vector)
            XmlSelectionBoundaryKind.WORK ->
                XmlSelectionBoundaryProbeWork.execute(vector, checkpoint)
            XmlSelectionBoundaryKind.NAMESPACE ->
                XmlSelectionBoundaryProbeAtoms.namespace(vector, checkpoint)
            XmlSelectionBoundaryKind.ATOMS ->
                XmlSelectionBoundaryProbeAtoms.atoms(vector, checkpoint)
            XmlSelectionBoundaryKind.PRUNE ->
                XmlSelectionBoundaryProbeAtoms.prune(vector, checkpoint)
            XmlSelectionBoundaryKind.PATH -> XmlSelectionBoundaryProbeAtoms.path(vector, checkpoint)
            XmlSelectionBoundaryKind.TEXT -> measure(vector, checkpoint)
            XmlSelectionBoundaryKind.POLICY ->
                XmlSelectionBoundaryProbePolicy.policy(vector, checkpoint)
            XmlSelectionBoundaryKind.ID ->
                XmlSelectionBoundaryProbePolicy.normalizeId(vector, checkpoint)
            XmlSelectionBoundaryKind.DOCUMENT ->
                XmlSelectionBoundaryProbeDocument.execute(vector, checkpoint)
        }
    }

    fun text(vector: XmlSelectionBoundaryVector): String = buildString {
        for (unit in vector.utf16CodeUnits) {
            check(unit in Char.MIN_VALUE.code..Char.MAX_VALUE.code)
            append(unit.toChar())
        }
    }

    fun snapshot(checkpoint: () -> Unit, isNamespaceFixture: Boolean = false): XmlSnapshot =
        XmlSnapshot.prepare(
            xml =
                if (isNamespaceFixture) {
                    XML_SELECTION_BOUNDARY_NAMESPACE_XML
                } else {
                    XML_SELECTION_BOUNDARY_ATOM_XML
                },
            work = XmlSelectionWork(XmlReferenceLimits(), checkpoint),
        )

    private fun measure(vector: XmlSelectionBoundaryVector, checkpoint: () -> Unit) {
        val bytes =
            XmlReferenceText.measure(
                text = text(vector),
                maximum = vector.numbers.first(),
                limitReason = XmlReferenceRejection.REFERENCE_LIMIT,
                invalidReason = XmlReferenceRejection.MALFORMED_REFERENCE,
                checkpoint = checkpoint,
            )
        check(bytes == vector.numbers[1]) { "The strict UTF-8 byte count differs." }
    }
}
