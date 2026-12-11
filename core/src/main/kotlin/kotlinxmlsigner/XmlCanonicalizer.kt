package kotlinxmlsigner

import kotlin.coroutines.coroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinxmlsigner.internal.c14n.CanonicalDocumentWriter
import kotlinxmlsigner.internal.c14n.CanonicalNamespaceOutput
import kotlinxmlsigner.internal.c14n.CanonicalOutputLimitExceeded
import kotlinxmlsigner.internal.c14n.InvalidUnicodeSequence
import kotlinxmlsigner.internal.c14n.InvalidXmlCharacter
import kotlinxmlsigner.internal.c14n.XmlSubtree
import kotlinxmlsigner.internal.xml.SecureXmlReader
import kotlinxmlsigner.internal.xml.XmlDocument
import kotlinxmlsigner.internal.xml.XmlOctetInput
import kotlinxmlsigner.internal.xmlwork.XmlTraversalWork
import kotlinxmlsigner.internal.xmlwork.XmlWorkFrame

/**
 * Inclusive Canonical XML 1.0/1.1 and Exclusive 1.0 for documents or complete element subtrees.
 *
 * These operations reject DTDs, unresolved entities and XML 1.1. They do not perform arbitrary
 * node-set transforms or create/verify signatures. Output is UTF-8 without an XML declaration, BOM
 * or trailing terminator.
 *
 * Parsing and serialization run on [workerDispatcher], which must provide worker execution when
 * this API is called from Android Main. The default is CPU-oriented. Caller cancellation propagates
 * separately from XML rejection. No scope, job, parser or mutable buffer is retained between
 * operations. Instances can be shared.
 *
 * @param limits per-operation input, structure, text and output budgets.
 * @param workerDispatcher injectable execution context; callers own its lifetime.
 */
// Six logical routes accept String and ByteArray; three helpers share one canonicalization
// pipeline.
// Review this local exception if the fixed 12 public/3 private function surface changes.
@Suppress("TooManyFunctions")
public class XmlCanonicalizer(
    private val limits: XmlLimits = XmlLimits(),
    private val workerDispatcher: CoroutineDispatcher = Dispatchers.Default,
) {
    /**
     * Canonicalizes the entire [xml] document, optionally retaining comments.
     *
     * [xml] is immutable logical text already decoded by the caller; any encoding declaration
     * describes the original source, not this method's output encoding. The input-byte limit counts
     * its strict UTF-8 representation. No external reference, schema, key, trust source or network
     * service is accessed.
     *
     * The returned array belongs to the caller. Failure/cancellation returns no partial output.
     * This method never changes the caller's dispatcher or scope.
     *
     * @throws XmlProcessingException if the document or a budget is rejected.
     * @throws kotlinx.coroutines.CancellationException if the caller cancels work.
     */
    public suspend fun canonicalizeDocument(
        xml: String,
        includeComments: Boolean = false,
    ): ByteArray = canonicalize(xml, includeComments, inclusiveNamespacePrefixes = null)

    /**
     * Canonicalizes an entire XML 1.0 document using the selected inclusive [version].
     *
     * Canonical XML 1.1 does not accept XML 1.1 input. For a complete document, no omitted-ancestor
     * attribute fixup is necessary, so both inclusive versions preserve the same attribute values.
     * Input validation, resource limits, cancellation and output ownership follow
     * [canonicalizeDocument].
     */
    public suspend fun canonicalizeDocument(
        xml: String,
        version: CanonicalXmlVersion,
        includeComments: Boolean = false,
    ): ByteArray =
        canonicalize(
            xml = xml,
            includeComments = includeComments,
            inclusiveNamespacePrefixes = null,
            version = version,
        )

    /**
     * Canonicalizes the entire [xml] document using Exclusive XML Canonicalization 1.0.
     *
     * [inclusiveNamespacePrefixes] contains PrefixList tokens: use `#default` for the default
     * namespace. Prefixes never encountered in the document are ignored, as required by the W3C
     * errata. Empty tokens are ignored. Values of attributes/text are not inspected for QName use;
     * callers must explicitly include any prefixes required by their application semantics. The
     * input document is validated first. The operation queries set membership only for the default
     * token and encountered namespace prefixes; it never enumerates or retains unused supplied
     * tokens. The caller must keep the set stable until this operation completes.
     *
     * This is a whole-document operation, not a subtree, XPath transform or signature operation. It
     * retains the input, output, cancellation and ownership contracts of [canonicalizeDocument].
     */
    public suspend fun canonicalizeExclusiveDocument(
        xml: String,
        includeComments: Boolean = false,
        inclusiveNamespacePrefixes: Set<String> = emptySet(),
    ): ByteArray = canonicalize(xml, includeComments, inclusiveNamespacePrefixes)

    /**
     * Canonicalizes one complete element subtree using inclusive Canonical XML 1.0.
     *
     * An empty [elementPath] selects the document element. Each subsequent zero-based ordinal
     * selects a child element, ignoring text, comments and processing instructions. The complete
     * source document is parsed and checked against all input budgets before selection. The caller
     * must keep the path stable until completion. Missing and negative path components are
     * rejected.
     *
     * The apex carries its in-scope namespaces and inherited XML-namespace attributes as required
     * by Canonical XML 1.0, including its historical xml:id/xml:base behavior. This is not
     * Canonical XML 1.1, an ID-reference resolver, arbitrary XPath or a verified-content handle.
     * Siblings and document-level comments/instructions outside the selected element are not
     * serialized.
     */
    public suspend fun canonicalizeElement(
        xml: String,
        elementPath: List<Int>,
        includeComments: Boolean = false,
    ): ByteArray =
        canonicalize(
            xml = xml,
            includeComments = includeComments,
            inclusiveNamespacePrefixes = null,
            elementPath = elementPath,
        )

    /**
     * Canonicalizes one complete element subtree using the selected inclusive [version].
     *
     * Selection follows [canonicalizeElement]. Version1.1 inherits xml:lang/xml:space, excludes
     * ancestor xml:id and other ordinary XML-namespace attributes, and combines xml:base values
     * along the omitted ancestor chain. Fixup does not rewrite the original owned snapshot or
     * resolve any resource. An element's own xml:base remains lexical when no omitted ancestor
     * carries xml:base. Descendants included in the selected subtree keep their own attributes.
     */
    public suspend fun canonicalizeElement(
        xml: String,
        elementPath: List<Int>,
        version: CanonicalXmlVersion,
        includeComments: Boolean = false,
    ): ByteArray =
        canonicalize(
            xml = xml,
            includeComments = includeComments,
            inclusiveNamespacePrefixes = null,
            elementPath = elementPath,
            version = version,
        )

    /**
     * Canonicalizes one complete element subtree using Exclusive Canonical XML 1.0.
     *
     * Selection follows [canonicalizeElement]. Ancestor namespace bindings remain available for
     * visible utilization and [inclusiveNamespacePrefixes], but ancestor xml:lang, xml:space,
     * xml:base and xml:id attributes are not imported. Prefix tokens and ownership follow
     * [canonicalizeExclusiveDocument]. The original parsed tree is never modified or reparsed.
     */
    public suspend fun canonicalizeExclusiveElement(
        xml: String,
        elementPath: List<Int>,
        includeComments: Boolean = false,
        inclusiveNamespacePrefixes: Set<String> = emptySet(),
    ): ByteArray =
        canonicalize(
            xml = xml,
            includeComments = includeComments,
            inclusiveNamespacePrefixes = inclusiveNamespacePrefixes,
            elementPath = elementPath,
        )

    /**
     * Canonicalizes owned UTF-8 or UTF-16 wire input using inclusive Canonical XML 1.0.
     *
     * Bytes are size-checked and copied before the first dispatcher suspension. The caller must
     * keep the array stable during that bounded copy; later mutation cannot change this operation.
     * Decoding, validation and serialization run on [workerDispatcher]. No input array is retained.
     * Both the complete wire length, including BOM, and the decoded string's strict UTF-8 size,
     * including a leading signature scalar before existing normalization, must fit
     * [XmlLimits.maxInputBytes]. Neither budget replaces the other.
     *
     * UTF-8 is the default without a signature. UTF-16 requires a BOM, or an explicit matching
     * UTF-16BE/UTF-16LE declaration. Only UTF-8, UTF-16, UTF-16BE and UTF-16LE declaration labels
     * are admitted, ignoring case. Malformed bytes, unsupported labels and contradictory framing
     * reject with [XmlRejection.MALFORMED_XML]. XML grammar/security rejections retain their
     * existing types. Cancellation propagates separately. Successful output is a caller-owned UTF-8
     * array.
     */
    public suspend fun canonicalizeDocument(
        xml: ByteArray,
        includeComments: Boolean = false,
    ): ByteArray = canonicalize(xml, includeComments, inclusiveNamespacePrefixes = null)

    /** Wire-input counterpart of the explicit inclusive-version [canonicalizeDocument]. */
    public suspend fun canonicalizeDocument(
        xml: ByteArray,
        version: CanonicalXmlVersion,
        includeComments: Boolean = false,
    ): ByteArray =
        canonicalize(
            xml = xml,
            includeComments = includeComments,
            inclusiveNamespacePrefixes = null,
            version = version,
        )

    /**
     * Wire-input counterpart of [canonicalizeExclusiveDocument], with identical prefix semantics.
     */
    public suspend fun canonicalizeExclusiveDocument(
        xml: ByteArray,
        includeComments: Boolean = false,
        inclusiveNamespacePrefixes: Set<String> = emptySet(),
    ): ByteArray = canonicalize(xml, includeComments, inclusiveNamespacePrefixes)

    /** Wire-input counterpart of inclusive Canonical XML 1.0 [canonicalizeElement]. */
    public suspend fun canonicalizeElement(
        xml: ByteArray,
        elementPath: List<Int>,
        includeComments: Boolean = false,
    ): ByteArray =
        canonicalize(
            xml = xml,
            includeComments = includeComments,
            inclusiveNamespacePrefixes = null,
            elementPath = elementPath,
        )

    /** Wire-input counterpart of the explicit inclusive-version [canonicalizeElement]. */
    public suspend fun canonicalizeElement(
        xml: ByteArray,
        elementPath: List<Int>,
        version: CanonicalXmlVersion,
        includeComments: Boolean = false,
    ): ByteArray =
        canonicalize(
            xml = xml,
            includeComments = includeComments,
            inclusiveNamespacePrefixes = null,
            elementPath = elementPath,
            version = version,
        )

    /** Wire-input counterpart of [canonicalizeExclusiveElement], preserving subtree context. */
    public suspend fun canonicalizeExclusiveElement(
        xml: ByteArray,
        elementPath: List<Int>,
        includeComments: Boolean = false,
        inclusiveNamespacePrefixes: Set<String> = emptySet(),
    ): ByteArray =
        canonicalize(
            xml = xml,
            includeComments = includeComments,
            inclusiveNamespacePrefixes = inclusiveNamespacePrefixes,
            elementPath = elementPath,
        )

    private suspend fun canonicalize(
        xml: String,
        includeComments: Boolean,
        inclusiveNamespacePrefixes: Set<String>?,
        elementPath: List<Int>? = null,
        version: CanonicalXmlVersion = CanonicalXmlVersion.XML_1_0,
    ): ByteArray =
        canonicalizeInput(
            includeComments = includeComments,
            inclusiveNamespacePrefixes = inclusiveNamespacePrefixes,
            elementPath = elementPath,
            version = version,
            read = { work ->
                SecureXmlReader.read(
                    xml = xml,
                    limits = limits,
                    checkpoint = work.checkpoint,
                    frame = work.frame,
                )
            },
        )

    private suspend fun canonicalize(
        xml: ByteArray,
        includeComments: Boolean,
        inclusiveNamespacePrefixes: Set<String>?,
        elementPath: List<Int>? = null,
        version: CanonicalXmlVersion = CanonicalXmlVersion.XML_1_0,
    ): ByteArray {
        val callerContext = coroutineContext
        val owned =
            XmlOctetInput.snapshot(xml, limits.maxInputBytes) { callerContext.ensureActive() }
        return canonicalizeInput(
            includeComments = includeComments,
            inclusiveNamespacePrefixes = inclusiveNamespacePrefixes,
            elementPath = elementPath,
            version = version,
            read = { work ->
                XmlOctetInput.read(
                    owned = owned,
                    limits = limits,
                    checkpoint = work.checkpoint,
                    frame = work.frame,
                )
            },
        )
    }

    private suspend fun canonicalizeInput(
        includeComments: Boolean,
        inclusiveNamespacePrefixes: Set<String>?,
        elementPath: List<Int>?,
        version: CanonicalXmlVersion,
        read: (XmlTraversalWork) -> XmlDocument,
    ): ByteArray =
        withContext(workerDispatcher) {
            val operationContext = coroutineContext
            val checkpoint: () -> Unit = { operationContext.ensureActive() }
            checkpoint()
            try {
                val work = XmlTraversalWork(checkpoint, operationContext[XmlWorkFrame])
                val parsed = read(work)
                val document =
                    if (elementPath == null) {
                        parsed
                    } else {
                        XmlSubtree.select(
                            document = parsed,
                            path = elementPath,
                            isExclusive = inclusiveNamespacePrefixes != null,
                            version = version,
                            work = work,
                        )
                    }
                val prefixes =
                    CanonicalNamespaceOutput.prefixes(
                        document,
                        inclusiveNamespacePrefixes,
                        checkpoint,
                    )
                CanonicalDocumentWriter.write(
                        document = document,
                        includeComments = includeComments,
                        maxOutputBytes = limits.maxOutputBytes,
                        work = work,
                        inclusivePrefixes = prefixes,
                    )
                    .also { checkpoint() }
            } catch (_: CanonicalOutputLimitExceeded) {
                throw XmlProcessingException(XmlRejection.OUTPUT_LIMIT)
            } catch (_: InvalidXmlCharacter) {
                throw XmlProcessingException(XmlRejection.INVALID_CHARACTER)
            } catch (_: InvalidUnicodeSequence) {
                throw XmlProcessingException(XmlRejection.INVALID_CHARACTER)
            }
        }
}
