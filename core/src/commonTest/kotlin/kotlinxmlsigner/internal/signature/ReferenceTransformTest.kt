package kotlinxmlsigner.internal.signature

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlinxmlsigner.CanonicalXmlVersion

private fun transformXml(algorithm: String, body: String = ""): String =
    "<Transform Algorithm='$algorithm'>$body</Transform>"

internal class ReferenceTransformTest {
    private val enveloped = transformXml(SignatureAlgorithms.ENVELOPED)
    private val canonical = transformXml(SignatureAlgorithms.C14N11_COMMENTS)
    private val base64 = transformXml(SignatureAlgorithms.BASE64)
    private val xpath =
        transformXml(algorithm = BooleanXPathParameters.ALGORITHM, body = "<XPath>true()</XPath>")
    private val filter = XPathFilter2Parameters.ALGORITHM
    private val clause =
        transformXml(
            algorithm = filter,
            body = "<XPath xmlns='$filter' Filter='intersect'>/</XPath>",
        )
    private val unsupported = SignatureRejection.UNSUPPORTED_TRANSFORM
    private val parameters = SignatureRejection.UNSUPPORTED_PARAMETERS

    @Test
    fun retainsTerminalMethod() {
        val methods = parse(enveloped + canonical)
        assertEquals(expected = SignatureAlgorithms.ENVELOPED, actual = methods.first().algorithm)
        assertNull(methods.first().canonicalization)
        val expected =
            SignatureCanonicalization(
                uri = SignatureAlgorithms.C14N11_COMMENTS,
                version = CanonicalXmlVersion.XML_1_1,
                isIncludingComments = true,
            )
        assertEquals(expected = expected, actual = methods.last().canonicalization)
    }

    @Test
    fun requiresExtendedContext() {
        for (method in listOf(base64, xpath, clause)) {
            assertDescriptorFailure(unsupported) { parse(method) }
        }
        val decoded = parse(base64, extended = true).single()
        assertEquals(expected = SignatureAlgorithms.BASE64, actual = decoded.algorithm)
        for (method in listOf(xpath, clause)) {
            val pair = parse(method + canonical, extended = true)
            assertEquals(expected = 2, actual = pair.size)
            assertNull(pair.first().canonicalization)
            assertEquals(
                expected = SignatureAlgorithms.C14N11_COMMENTS,
                actual = pair.last().canonicalization?.uri,
            )
        }
    }

    @Test
    fun rejectsInvalidOrdering() {
        val invalid =
            listOf(
                canonical + enveloped,
                canonical + canonical,
                enveloped + xpath,
                base64 + canonical,
                enveloped + base64,
            )
        for (methods in invalid) {
            assertDescriptorFailure(unsupported) { parse(methods, extended = true) }
        }
        val triple = enveloped + canonical + canonical
        assertDescriptorFailure(SignatureRejection.TRANSFORM_COUNT_LIMIT) { parse(triple) }
        assertDescriptorFailure(unsupported) { parse(triple, maximum = 3) }
        assertDescriptorFailure(SignatureRejection.TRANSFORM_COUNT_LIMIT) {
            parse(enveloped, maximum = 0)
        }
    }

    @Test
    fun rejectsMalformedTransforms() {
        for (invalid in listOf("", "<Transform/>")) {
            assertDescriptorFailure(SignatureRejection.STRUCTURE) { parse(invalid) }
        }
        assertDescriptorFailure(unsupported) { parse(transformXml("urn:other")) }
        for (method in listOf(SignatureAlgorithms.BASE64, SignatureAlgorithms.ENVELOPED)) {
            assertDescriptorFailure(parameters) {
                parse(transformXml(algorithm = method, body = "<P/>"), extended = true)
            }
        }
    }

    @Test
    fun preservesExclusivePrefixes() {
        val parameter = exclusive("PrefixList='  #default p  q p '")
        val result =
            parse(transformXml(algorithm = SignatureAlgorithms.EXCLUSIVE, body = parameter))
                .single()
        assertEquals(
            expected = setOf("#default", "p", "q"),
            actual = result.canonicalization?.inclusivePrefixes,
        )
        val blank = exclusive("PrefixList='  '")
        val empty =
            parse(transformXml(algorithm = SignatureAlgorithms.EXCLUSIVE, body = blank)).single()
        assertEquals(expected = emptySet(), actual = empty.canonicalization?.inclusivePrefixes)
    }

    @Test
    fun rejectsUnsupportedParameters() {
        val good = exclusive("PrefixList='p'")
        val invalid =
            listOf(
                good + good,
                "<InclusiveNamespaces PrefixList='p'/>",
                "<Other xmlns='${SignatureAlgorithms.EXCLUSIVE_NAMESPACE}'/>",
                exclusive(""),
                exclusive("PrefixList='bad:name'"),
                exclusive(attributes = "PrefixList='p'", body = "<Extra/>"),
            )
        for (body in invalid) {
            assertDescriptorFailure(parameters) {
                parse(transformXml(SignatureAlgorithms.EXCLUSIVE, body))
            }
        }
        assertDescriptorFailure(parameters) {
            parse(transformXml(algorithm = SignatureAlgorithms.C14N10, body = good))
        }
    }

    @Test
    fun distinguishesMethodErrors() {
        val missing =
            referenceTree("<CanonicalizationMethod xmlns='${SignatureAlgorithms.NAMESPACE}'/>")
        assertDescriptorFailure(SignatureRejection.STRUCTURE) {
            SignatureCanonicalizationParser(missing).parse(missing.snapshot.rootKey)
        }
        val unknown =
            referenceTree(
                "<CanonicalizationMethod xmlns='${SignatureAlgorithms.NAMESPACE}' Algorithm='urn:unknown'/>",
            )
        assertDescriptorFailure(SignatureRejection.UNSUPPORTED_CANONICALIZATION) {
            SignatureCanonicalizationParser(unknown).parse(unknown.snapshot.rootKey)
        }
    }

    private fun exclusive(attributes: String, body: String = ""): String =
        "<InclusiveNamespaces xmlns='${SignatureAlgorithms.EXCLUSIVE_NAMESPACE}' $attributes>$body</InclusiveNamespaces>"

    private fun parse(
        body: String,
        extended: Boolean = false,
        maximum: Int = 2,
    ): List<SignatureTransform> {
        val tree =
            referenceTree("<Transforms xmlns='${SignatureAlgorithms.NAMESPACE}'>$body</Transforms>")
        val parser =
            SignatureTransformParser(
                tree,
                SignatureOperationLimits(maxTransformsPerReference = maximum),
            )
        val key = tree.snapshot.rootKey
        return if (extended) {
            parser.parse(key, allowExtendedTransforms = true)
        } else {
            parser.parse(key)
        }
    }
}
