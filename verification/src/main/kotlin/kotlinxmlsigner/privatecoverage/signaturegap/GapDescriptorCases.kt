package kotlinxmlsigner.privatecoverage.signaturegap

import java.util.Base64
import kotlinxmlsigner.internal.reference.XmlReferenceRejection
import kotlinxmlsigner.internal.signature.SignatureAlgorithms
import kotlinxmlsigner.internal.signature.SignatureCanonicalizationParser
import kotlinxmlsigner.internal.signature.SignatureOperationLimits
import kotlinxmlsigner.internal.signature.SignatureReferenceParser
import kotlinxmlsigner.internal.signature.SignatureRejection
import kotlinxmlsigner.internal.signature.SignatureTransformParser

private const val ZERO_SHA256 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
private const val SHORT_SHA256_BYTES = 31
private const val LONG_SHA256_BYTES = 33

internal suspend fun GapSuite.referenceCases() {
    fun parse(
        attributes: String = "URI=\"#p1\"",
        method: String = """<ds:DigestMethod Algorithm="${SignatureAlgorithms.SHA256}"/>""",
        digest: String = ZERO_SHA256,
    ) {
        val tree =
            tree(
                """<ds:Reference xmlns:ds="$GAP_DS" $attributes>$method<ds:DigestValue>$digest</ds:DigestValue></ds:Reference>""",
            )
        SignatureReferenceParser(tree, SignatureOperationLimits()).parse(tree.snapshot.rootKey)
    }
    case("SG021") {
        expectReference(XmlReferenceRejection.MISSING_REFERENCE_CONTEXT) { parse(attributes = "") }
    }
    case("SG022") {
        expectShape(SignatureRejection.UNSUPPORTED_MANIFEST) {
            parse(attributes = """URI="#p1" Type="${SignatureAlgorithms.MANIFEST}"""")
        }
    }
    case("SG023") {
        expectShape(SignatureRejection.STRUCTURE) { parse(method = "<ds:DigestMethod/>") }
    }
    case("SG024") {
        expectShape(SignatureRejection.UNSUPPORTED_DIGEST_ALGORITHM) {
            parse(
                method =
                    """<ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>""",
            )
        }
    }
    case("SG025") {
        expectShape(SignatureRejection.UNSUPPORTED_PARAMETERS) {
            parse(
                method =
                    """<ds:DigestMethod Algorithm="${SignatureAlgorithms.SHA256}"><ds:Parameter/></ds:DigestMethod>""",
            )
        }
    }
    case("SG026") { expectShape(SignatureRejection.DIGEST_ENCODING) { parse(digest = "AB==") } }
    case("SG027") {
        expectShape(SignatureRejection.DIGEST_ENCODING) {
            parse(digest = Base64.getEncoder().encodeToString(ByteArray(SHORT_SHA256_BYTES)))
        }
    }
    case("SG028") {
        expectShape(SignatureRejection.DIGEST_ENCODING) {
            parse(digest = Base64.getEncoder().encodeToString(ByteArray(LONG_SHA256_BYTES)))
        }
    }
}

internal suspend fun GapSuite.transformCases() {
    fun transform(uri: String): String = """<ds:Transform Algorithm="$uri"/>"""
    fun parse(children: String, maximum: Int = 2) {
        val tree = tree("""<ds:Transforms xmlns:ds="$GAP_DS">$children</ds:Transforms>""")
        SignatureTransformParser(
                tree,
                SignatureOperationLimits(maxTransformsPerReference = maximum),
            )
            .parse(tree.snapshot.rootKey)
    }
    case("SG029") { expectShape(SignatureRejection.STRUCTURE) { parse(children = "") } }
    case("SG030") {
        expectShape(SignatureRejection.TRANSFORM_COUNT_LIMIT) {
            parse(
                children =
                    transform(SignatureAlgorithms.ENVELOPED) +
                        transform(SignatureAlgorithms.C14N11),
                maximum = 1,
            )
        }
    }
    case("SG031") {
        expectShape(SignatureRejection.STRUCTURE) { parse(children = "<ds:Transform/>") }
    }
    case("SG032") {
        expectShape(SignatureRejection.UNSUPPORTED_TRANSFORM) {
            parse(children = transform("urn:unknown-transform"))
        }
    }
    case("SG033") {
        expectShape(SignatureRejection.UNSUPPORTED_PARAMETERS) {
            parse(
                children =
                    """<ds:Transform Algorithm="${SignatureAlgorithms.ENVELOPED}"><ds:Parameter/></ds:Transform>""",
            )
        }
    }
    case("SG034") {
        expectShape(SignatureRejection.UNSUPPORTED_TRANSFORM) {
            parse(
                children =
                    transform(SignatureAlgorithms.C14N11) +
                        transform(SignatureAlgorithms.ENVELOPED),
            )
        }
    }
    case("SG035") {
        expectShape(SignatureRejection.UNSUPPORTED_TRANSFORM) {
            parse(
                children =
                    transform(SignatureAlgorithms.ENVELOPED) +
                        transform(SignatureAlgorithms.ENVELOPED),
            )
        }
    }
}

internal suspend fun GapSuite.canonicalizationCases() {
    fun parse(parameter: String, uri: String = GAP_EXCLUSIVE): Set<String>? {
        val tree =
            tree(
                """<ds:CanonicalizationMethod xmlns:ds="$GAP_DS" xmlns:ec="$GAP_EXCLUSIVE" Algorithm="$uri">$parameter</ds:CanonicalizationMethod>""",
            )
        return SignatureCanonicalizationParser(tree).parse(tree.snapshot.rootKey).inclusivePrefixes
    }
    case("SG036") {
        expectShape(SignatureRejection.UNSUPPORTED_PARAMETERS) {
            parse(parameter = "<ec:InclusiveNamespaces/>")
        }
    }
    case("SG037") {
        expectShape(SignatureRejection.UNSUPPORTED_PARAMETERS) {
            parse(parameter = """<x:InclusiveNamespaces xmlns:x="urn:foreign" PrefixList="p"/>""")
        }
    }
    case("SG038") {
        expectShape(SignatureRejection.UNSUPPORTED_PARAMETERS) {
            parse(parameter = """<ec:Wrong PrefixList="p"/>""")
        }
    }
    case("SG039") {
        expectShape(SignatureRejection.UNSUPPORTED_PARAMETERS) {
            parse(
                parameter = """<ec:InclusiveNamespaces PrefixList="p"/>""",
                uri = SignatureAlgorithms.C14N11,
            )
        }
    }
    case("SG040") {
        val prefixes =
            parse(
                parameter =
                    """<ec:InclusiveNamespaces PrefixList="&#9; #default&#10;p&#13; p "/>""",
            )
        check(prefixes == setOf("#default", "p"))
        // A defensive owned-set contract: no cast or mutation of a caller-forged descriptor.
        check(prefixes.toList() == listOf("#default", "p"))
    }
}
