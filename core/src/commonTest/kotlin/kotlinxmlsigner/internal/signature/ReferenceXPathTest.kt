package kotlinxmlsigner.internal.signature

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinxmlsigner.internal.reference.XmlReferenceSelection
import kotlinxmlsigner.internal.xml.elementAtPath

internal class ReferenceXPathTest {
    private val boolean = BooleanXPathParameters.ALGORITHM
    private val filter = XPathFilter2Parameters.ALGORITHM
    private val unsupported = SignatureRejection.UNSUPPORTED_PARAMETERS

    @Test
    fun bindsExpressionNamespaces() {
        val path =
            "<XPath xmlns:d='${SignatureAlgorithms.NAMESPACE}'>ancestor-or-self::d:XPath</XPath>"
        val tree = transform(algorithm = boolean, body = path)
        val snapshot = tree.snapshot
        val parameter = snapshot.elementAtPath(listOf(0)) {}
        val input = XmlReferenceSelection.rootElement(snapshot, tree.work)
        val predicate = BooleanXPathParameters.read(tree, snapshot.rootKey)
        val output = predicate.apply(input, tree.work)
        assertFalse(output.contains(snapshot.rootKey, tree.work))
        assertTrue(output.contains(parameter, tree.work))
    }

    @Test
    fun identifiesHereInSource() {
        val body =
            clause(operation = "subtract", expression = "here()/ancestor::d:Transform[1]") +
                clause(operation = "union", expression = "//f:XPath")
        val tree = transform(filter, body)
        val snapshot = tree.snapshot
        val input = XmlReferenceSelection.rootElement(snapshot, tree.work)
        val clauses = XPathFilter2Parameters.read(tree, snapshot.rootKey)
        val output = clauses.apply(input, tree.work)
        assertFalse(output.contains(snapshot.rootKey, tree.work))
        for (index in listOf(0, 1)) {
            val expression = snapshot.elementAtPath(listOf(index)) {}
            assertTrue(output.contains(expression, tree.work))
        }
    }

    @Test
    fun requiresMatchingAlgorithms() {
        val other = transform(algorithm = SignatureAlgorithms.ENVELOPED, body = "")
        assertDescriptorFailure(unsupported) {
            BooleanXPathParameters.read(other, other.snapshot.rootKey)
        }
        assertDescriptorFailure(unsupported) {
            XPathFilter2Parameters.read(other, other.snapshot.rootKey)
        }
    }

    @Test
    fun rejectsInvalidParameterLists() {
        val path = "<XPath>true()</XPath>"
        for (body in listOf("", path + path, "<XPath>  </XPath>")) {
            val tree = transform(boolean, body)
            assertDescriptorFailure(unsupported) {
                BooleanXPathParameters.read(tree, tree.snapshot.rootKey)
            }
        }
        for (body in
            listOf(
                "",
                clause(operation = "unknown", expression = "/"),
                clause(operation = "intersect", expression = " "),
            )) {
            val tree = transform(filter, body)
            assertDescriptorFailure(unsupported) {
                XPathFilter2Parameters.read(tree, tree.snapshot.rootKey)
            }
        }
    }

    @Test
    fun boundsFilterClauseCount() {
        val maximum = 16
        val body = clause(operation = "intersect", expression = "/")
        val tree = transform(algorithm = filter, body = body.repeat(maximum))
        val admitted = XPathFilter2Parameters.read(tree, tree.snapshot.rootKey)
        val input = XmlReferenceSelection.rootElement(tree.snapshot, tree.work)
        val output = admitted.apply(input, tree.work)
        assertTrue(output.contains(tree.snapshot.rootKey, tree.work))
        val larger = transform(algorithm = filter, body = body.repeat(maximum + 1))
        assertDescriptorFailure(SignatureRejection.VALUE_LIMIT) {
            XPathFilter2Parameters.read(larger, larger.snapshot.rootKey)
        }
    }

    private fun clause(operation: String, expression: String): String =
        "<f:XPath xmlns:f='$filter' xmlns:d='${SignatureAlgorithms.NAMESPACE}' Filter='$operation'>$expression</f:XPath>"

    private fun transform(algorithm: String, body: String): SignatureTree =
        referenceTree(
            "<Transform xmlns='${SignatureAlgorithms.NAMESPACE}' Algorithm='$algorithm'>$body</Transform>",
        )
}
