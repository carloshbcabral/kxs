# kxs

kxs is an Android library in development for Kotlin applications that sign XML and read authenticated content. **This repository publishes development source. A qualified library release and qualified signature profiles are pending.** The minimum Android version is Android 11 (API 30). Selected operations have run on API 30 and 37 x86_64 emulators in debug and R8 builds. These results cover the tested operations and keys. Physical devices, ARM and hardware-backed key properties need separate evidence.

The [multiplatform development build](CONTRIBUTING.md#multiplatform-development-build) covers a subset of Core. The Android APIs below describe the default build.

Choose the operation by the content your application needs to use.

| Input or task | Development API and result |
| --- | --- |
| XML element | `XmlSignatureCreator` signs supported document forms. `XmlSignatureVerifier.verify` returns an admitted element only when the selected reference covers the required payload. |
| XAdES Classic BES or Baseline B-B | Choose the profile-specific creator and verifier. The verifier binds the signed properties, signing certificate and required payload. See [XAdES signing and verification](#xades-signing-and-verification). |
| Detached bytes | `createDetached` and `verifyDetached` bind one exact logical URI to raw octets supplied by the application. |
| SAML or SOAP | For SAML use `XmlSignatureVerifier.verifySamlAssertion`, `verifySamlResponse` or `XmlSamlMetadataVerifier.verify` for the object you expect. For WS-Security, pass the required headers to `XmlSoapSignatureVerifier.verify`. Its short overload requests no additional headers. Consume the verified Body and required headers. The receiver applies audience, destination, freshness and replay policy as applicable. |
| Package or fiscal document | Select the named format, document version and operation below. Read only the members or subtrees identified by its verification result. |
| Offline certificate or timestamp evidence | The optional `evidence-core` module checks supplied evidence against explicit inputs. Applications select anchors, validation time and policy. |

Core owns XML-DSig processing and canonicalization. Android/JCA performs key operations and cryptographic primitives. Generic XML verification reports signature integrity and content coverage separately. It leaves signer trust, certificate path, revocation, time and profile conformance unassessed. Full XAdES profiles, archive renewal and preservation remain development objectives.

The current source exposes a suspending whole-document canonicalization operation
for already decoded XML 1.0 strings. It handles namespaces, attribute ordering,
canonical escaping, comments and processing instructions, with input, structure,
text and output budgets. Work uses `Dispatchers.Default` unless the caller
provides another worker dispatcher. Cancellation propagates without returning
partial output. The public API requires kotlinx.coroutines.

For example, from an existing coroutine:

```kotlin
import kotlinxmlsigner.XmlCanonicalizer
import kotlinxmlsigner.XmlLimits

val canonicalizer = XmlCanonicalizer(
    limits = XmlLimits(maxInputBytes = 65_536, maxOutputBytes = 262_144),
)
val canonicalUtf8 = canonicalizer.canonicalizeDocument(
    xml = "<order number='42'/>",
    includeComments = false,
)
// UTF-8 bytes representing: <order number="42"></order>
```

The canonicalization methods also accept an XML `ByteArray`. UTF-8 is the default. UTF-16 requires a BOM or an explicit matching UTF-16BE/UTF-16LE declaration. Malformed bytes and conflicting declarations are rejected. Both the wire length and the strict UTF-8 size of the decoded input must fit the input budget. Keep the array stable during the bounded copy before the first dispatcher suspension. Decoding uses the owned copy on the worker.

When upgrading existing code, give callable references to overloaded methods
an explicit function type if Kotlin cannot infer the input type.

This operation implements a limited whole-document Canonical XML 1.0 increment;
it is not a fully qualified canonicalization or signature implementation. DTDs,
XML 1.1, node subsets, signature transforms and signature creation/verification
are outside this operation. It performs no external resource resolution.

`canonicalizeExclusiveDocument` additionally provides whole-document Exclusive
Canonical XML 1.0, with optional comments and inclusive namespace prefix tokens.
It emits bindings used by element/attribute names, plus encountered explicitly
included prefixes. Use `#default` to include the default namespace. Prefixes used
only inside text or attribute values need explicit inclusion when required by
the application. Unknown prefix tokens are ignored. Keep the supplied set stable
until the suspending operation returns.

```kotlin
val exclusiveUtf8 = canonicalizer.canonicalizeExclusiveDocument(
    xml = "<order xmlns:t='urn:example:types' type='t:Retail'/>",
    inclusiveNamespacePrefixes = setOf("t"),
)
```

This additional operation preserves the same budgets, worker execution,
cancellation and result ownership. It does not qualify a complete Exclusive C14N
or signature profile.

For a complete element subtree, use `canonicalizeElement` for inclusive C14N 1.0
or `canonicalizeExclusiveElement` for Exclusive C14N 1.0. An empty path selects the
document element; each index selects a zero-based child **element**, ignoring text,
comments and processing instructions. The complete source is validated and
budgeted before selection, including content outside the selected branch.

```kotlin
val subtreeUtf8 = canonicalizer.canonicalizeExclusiveElement(
    xml = "<envelope xmlns:p='urn:example:orders'><p:order number='42'/></envelope>",
    elementPath = listOf(0),
)
// <p:order xmlns:p="urn:example:orders" number="42"></p:order>
```

Ancestor namespace context remains available. Inclusive 1.0 imports inherited
`xml:*` attributes, including its historical `xml:id` and lexical `xml:base`
behavior; Exclusive 1.0 omits that import. A path identifies a position, without
resolving ID references or proving signature coverage. These operations do not
implement arbitrary node sets or XPath transforms.

The inclusive document and element operations also accept an explicit
`CanonicalXmlVersion`. Existing calls keep their Canonical XML 1.0 behavior.
Version `XML_1_1` selects Canonical XML 1.1 over **XML 1.0 input**. It inherits
`xml:lang`/`xml:space`, omits inherited `xml:id` and ordinary `xml:*` attributes,
and fixes up `xml:base` when an omitted ancestor carries a base attribute.
Whole-document attributes and the selected subtree's included descendants keep
their lexical values. Raw base components preserve Unicode, spaces and percent
spelling; no resource is resolved. Joins use the RFC 3986 non-strict same-scheme
option. Raw handling of values outside the XML Base LEIRI grammar does not
establish their application-specific URI semantics.

```kotlin
val inclusive11Utf8 = canonicalizer.canonicalizeElement(
    xml = "<envelope xml:id='outer' xml:base='orders/'><order xml:base='42'/></envelope>",
    elementPath = listOf(0),
    version = kotlinxmlsigner.CanonicalXmlVersion.XML_1_1,
)
// <order xml:base="orders/42"></order>
```

This increment is under qualification and does not establish complete C14N 1.1
conformance or signature support. Exclusive canonicalization remains version 1.0.

XML name validation includes the supplementary Unicode ranges of XML 1.0 Fifth
Edition. The build carries a maintained xmlutil correction for scalar name
consumption and malformed QName rejection. It uses a distinct artifact under
the project's namespace; it is not an official xmlutil release. The source patch,
pinned provenance, upstream license and reproducible recipe are in
[vendor/xmlutil-core](vendor/xmlutil-core). Library-owned namespace, syntax,
entity and resource guards remain mandatory.

`XmlProcessingException.reason` reports a rejection category without exposing
the supplied document or a parser exception as its cause. The returned byte array
belongs to the caller. Input strings must already be decoded correctly; the input
byte budget measures their strict UTF-8 representation.

Installation instructions and a tested support matrix will
accompany consumable releases. Do not use this development snapshot to process
production signatures.

## Signature verification development API

`XmlSignatureVerifier.verify` is a suspending integrity and required-content
operation. The development API admits RSA-SHA256 and ECDSA-SHA256/384/512 signatures
with SHA-256 References, same-document URIs and the transform profiles below. ECDSA accepts P-256, P-384 and P-521 with exact named-curve
parameters and XMLDSig fixed-width r||s SignatureValue encoding. The default
verification operation rejects other algorithms, external references and
Manifest processing. Preserved development increments passed bounded host development,
interoperability and primary coverage controls. Their bounded functional matrices
also passed API 30/37 x86_64 emulator consumers in debug and R8 release configurations.
An independent host oracle verified the 480 XML documents produced by those
Android consumers and 960 tamper scenarios. Complete profile qualification remains
pending.
It is not a supported signature profile or a released artifact.

Supply decoded XML, a stable caller-owned JCA `PublicKey` and an exact
`XmlPayloadRequirement`. An `XmlElementLocation` carries the zero-based
child-element path, expected expanded name and actual parent expanded name.
Only the document element has a null parent name. `XmlSignatureSelection.Unique`
requires exactly one Signature in the complete parsed source; `At` requires its
exact location. Neither mode silently selects the first matching Signature.
Register ID attribute expanded names explicitly with `XmlSignatureIdPolicy`;
ordinary spellings such as `Id` are not guessed. Automatic `xml:id` processing
can be configured separately.

`XmlSignatureRejected` carries a typed failure. `XmlSignatureChecked` reports SignatureValue, each ordered Reference, aggregate integrity and required-payload coverage. `INVALID` means a comparison ran and failed. `NOT_EVALUATED` means a check did not finish. A coverage mismatch preserves completed cryptographic results.

For example, an application expecting a signed document element named `order` can use the following with a key from its own policy. Select `expectedKey` independently of the document. The default payload policy chooses Reference zero, excludes comments and permits removal of the exact owning enveloped Signature by its transform.

```kotlin
import java.security.PublicKey
import kotlinxmlsigner.XmlCanonicalAttribute
import kotlinxmlsigner.XmlElementLocation
import kotlinxmlsigner.XmlExpandedName
import kotlinxmlsigner.XmlPayloadRequirement
import kotlinxmlsigner.XmlSignatureChecked
import kotlinxmlsigner.XmlSignatureVerifier

public suspend fun verifiedOrderAttributes(
    signedXml: String,
    expectedKey: PublicKey,
): List<XmlCanonicalAttribute>? {
    val order = XmlPayloadRequirement(
        location = XmlElementLocation(emptyList(), XmlExpandedName("", "order"), null),
    )
    val result = XmlSignatureVerifier().verify(signedXml, expectedKey, order)
    return (result as? XmlSignatureChecked)?.payload?.root?.attributes()
}
```

Stop processing when this function returns null, including when the signature is valid but the order lacks complete coverage. All direct References must validate, and one selected witness must cover the entire requested element. Partial witnesses cannot be combined.

The payload's `XmlPayloadElement` exposes an immutable canonical projection.
Potentially large attribute, content, namespace and enclosing XML-context reads
are suspending, use the borrowed worker dispatcher and receive fresh query
budgets. Values are the logical values actually committed by canonicalization;
derived `xml:base` values are identified rather than replaced with original
source strings. Text is coalesced without claiming original CDATA boundaries.
The comment policy controls required protection and exposure. Source locations
are observed policy metadata, not independently authenticated ancestry.

Declare application namespace requirements with `XmlRequiredNamespaceBinding`
when interpreting QName-valued strings. The expected URI must agree with both
the owned source and the chosen Reference's actual output context. A source-only
binding or SignedInfo-only PrefixList cannot satisfy that requirement. Verification
does not rewrite signed parameters or resolve namespace resources.

The supplied key is not a trust anchor. KeyInfo does not supply a verification
key or establish signer trust. Signer trust, certificate paths, revocation,
trusted time and application profiles remain explicitly `NOT_ASSESSED`.
Operation and receipt limits reject excess work without returning partial
admitted content; caller cancellation propagates separately. No provider is
registered. The library does not fetch external resources or open a system trust
store or key store.

The 0.1.0-dev.14 Android/Kotlin development API adds bounded creation of a second
sibling XML signature while preserving an explicitly selected existing signature.
Its selection, verification and resource limits are described below.

Local qualification fixtures exercised API 30 and 37 x86_64 consumers in debug
and R8 release configurations, including opaque Android Keystore keys. These
observations do not qualify physical devices, ARM targets or hardware-backed-key
guarantees. Coverage has not met the required development gate. Reproducible
end-to-end verification and release qualification remain incomplete. Earlier
snapshots' results do not qualify this increment.

### Detached octets

Use `XmlSignatureCreator.createDetached` to sign raw bytes under one explicit logical URI. For verification, pass `XmlDetachedPayloadRequirement` with the independently expected absolute ASCII URI (without a fragment) and a bounded `XmlDetachedResourceResolver` to `XmlSignatureVerifier.verifyDetached`. The verifier checks the URI and authenticates SignedInfo before asking the resolver for bytes. A null response means missing, and an empty array is a present resource. Keep the returned buffer stable during capture. The application owns any I/O and enforces its read limit before allocation.

Consume `XmlDetachedSignatureChecked.payload` only when present. Its `bytes` property returns a copy of the authenticated octets. Resolving the URI again can return different content.

### Same-document reference transforms

Verification accepts the enveloped-signature transform and the supported reference
canonicalization methods. For inclusive SignedInfo canonicalization, the verifier
also accepts these bounded profiles.

| Transform | Accepted profile |
| --- | --- |
| XPath Filter 2 | Up to 16 ordered intersect, subtract or union clauses selecting element or document roots. Expressions support absolute child and descendant paths, the document root, up to eight paths in a union, and the nearest matching ancestor of the XPath parameter with `here()/ancestor::QName[1]`. A path may contain up to 16 steps. Element tests use ASCII QNames, with name wildcards available for these paths. |
| XPath | One expression chosen from `true()`, `false()`, `ancestor-or-self::QName`, or `not(ancestor-or-self::QName)`. QNames use ASCII XML name characters. |
| Base64 | One parameter-free terminal transform. It decodes selected text in source order using strict XML base64 syntax and checks the digest of the decoded bytes. The binary result supplies no XML coverage witness. |

Each XPath parameter supplies its namespace bindings. The verifier authenticates
SignatureValue before evaluating expressions. Expressions are limited to 1,024
characters and use the operation's selection budget. One XPath transform may be
followed by one supported canonicalization transform. A reference that omits
content required by the payload policy cannot provide that payload's coverage
witness, even when its digest is valid.


## Migrating SAML metadata time

Recompile callers of `XmlSamlMetadataVerification.selectEntity` and
`XmlSamlMetadataEntitySelection.Selected.validUntil`. Both now use
`kotlin.time.Instant` in place of `java.time.Instant`. This changes their
binary signatures. Update the import and any application time conversions.

```kotlin
import kotlin.time.Instant

// Inside a coroutine, after verifying the signed metadata
val at = Instant.parse("2030-01-01T00:00:00Z")
val selection = verification.selectEntity(entityId = entityId, at = at)
```

Supply the evaluation instant explicitly. Selection uses the earliest applicable
`validUntil` on the entity and its covered ancestors. At the exact deadline the
entity has expired. An absent deadline does not establish trust or freshness.

For interoperability, emit UTC timestamps ending in `Z`. Metadata selection
also reads numeric offsets in `±HH`, `±HH:MM` and `±HH:MM:SS` form. Earlier
Android builds rejected `+01` on API 30 and 37 and `+01:00` on API 30.
Compact offsets such as `-0200` are rejected. Creating an assertion or response
still requires an `IssueInstant` ending in uppercase `Z`.

The parser accepts up to nine fractional digits. End of day (`24:00:00`
with an optional all-zero fraction) means the following midnight. Leap seconds,
empty fractions, negative zero years and out-of-range instants are rejected.
Parsing a timestamp alone does not validate a SAML profile.

## Migrating SOAP timestamp policies

`XmlSoapTimestampPolicy` now takes `kotlin.time.Duration` limits and a
`kotlin.time.Instant` receiver time in `evaluate`. The `createdAt`, `expiresAt`
and `evaluatedAt` properties of `XmlSoapTimestampFreshness.Fresh` also use
Kotlin instants. This breaks binary compatibility. Update Kotlin clients
using `java.time` types and recompile them. Java callers need an application-side
Kotlin adapter. The JVM constructor taking the underlying duration values is
private and the limit getters have mangled names. kxs provides no Java bridge.

For example, replace
`Duration.ofMinutes(5)` with `5.minutes` and pass a trusted receiver time.

```kotlin
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlinxmlsigner.XmlSoapSignatureVerification
import kotlinxmlsigner.XmlSoapTimestampFreshness
import kotlinxmlsigner.XmlSoapTimestampPolicy

public suspend fun checkTimestamp(
    verified: XmlSoapSignatureVerification,
    receivedAt: Instant,
): XmlSoapTimestampFreshness =
    XmlSoapTimestampPolicy(
        maximumAge = 5.minutes,
        clockSkew = 2.seconds,
        isExpirationRequired = true,
    ).evaluate(verified, receivedAt)
```

Choose finite limits. Maximum age must be positive and skew must be
nonnegative. Kotlin durations have millisecond precision beyond roughly
146 years. The largest finite duration is about 146 million years. Larger
magnitudes overflow to infinity. Check that your configured limits
are representable before converting them. The policy compares the signed
and receiver instants to the supplied limits at nanosecond boundaries.
It cannot recover precision already lost during conversion.

The signed timestamp uses UTC (`Z`, `+00:00` or `-00:00`), a four-digit year
from 0001 through 9999 and up to nine fractional digits. Hour 24 and leap
seconds are rejected. Expiration must be later than creation. Creation
exactly one skew interval in the future and age exactly at the limit are
allowed. Skew does not extend maximum age. At expiration plus skew, the
message has expired. Consume the verified Body only on `Fresh` and enforce
signer authorization and replay prevention separately.

## Signature creation development API

`XmlSignatureCreator.createEnveloped` creates one enveloped RSA or ECDSA signature
with a SHA-256 whole-document Reference. RSA-SHA256 remains the default. Select
`XmlSignatureAlgorithm.ECDSA_SHA256`, `ECDSA_SHA384` or `ECDSA_SHA512` explicitly
through `XmlEnvelopedSignatureOptions.signatureAlgorithm`; the key never selects
or changes the requested algorithm. The SignatureMethod hash does not change the
Reference digest algorithm. The operation borrows caller-owned JCA private and
public keys, performs the operation on its borrowed worker dispatcher and returns
either `XmlCreatedSignature` or a typed rejection without partial XML. The library
does not generate, store or export private keys or perform authentication UI.
ECDSA format conversion uses the bounded Awesn1 core dependency; cryptographic
operations and keys remain with the platform JCA provider. Consumers using only
RSA also receive this dependency. `maxSignatureBytes` bounds the decoded XML
signature, independently of the bounded native DER representation used by JCA.
The bounded Android Keystore controls passed on API 30/37 x86_64 emulators in
debug and R8 release configurations. This does not establish hardware protection,
physical-device support or per-operation biometric authentication. This
development API is not a production release.

The operation appends Signature as the root element's final child and rejects
documents that already contain a Signature. `XmlEnvelopedSignatureOptions` selects
the SignedInfo and Reference canonicalization methods explicitly. The empty URI
excludes comments before canonicalization; `#xpointer(/)` can commit comments when
a comments-preserving method is selected. Normalized output retains original
content, comments and processing instructions without promising original bytes.

The complete serialized result is reparsed and every generated Reference is
verified before any XML is returned. Canonical-byte limits include generation and
final verification; XML serialization has its own output limit. A created signature
does not establish certificate trust or application-profile compliance. Use the
verification API with an explicit payload requirement to admit application content.

`XmlSignatureCreator.createEnveloping` instead places the logical input document
inside one `Object` beneath a root `Signature`. Supply an explicit
`XmlEnvelopingSignatureOptions(objectId = "payload")` and an
`XmlSignatureIdPolicy` that registers `XmlExpandedName("", "Id")`. The library
does not infer ID attributes. It rejects invalid or conflicting IDs and existing
source signatures before signing. The sole Reference is `#payload`; SignedInfo
and the Reference use Exclusive C14N 1.0 without comments, with a SHA-256 Reference
digest. The options select the existing RSA/ECDSA signature algorithm explicitly.

Successful enveloping creation returns `XmlCreatedEnvelopingSignature` after
final serialized self-verification. It preserves comments in the output, but
this profile does not authenticate them. The same output/work limits,
cancellation, borrowed key ownership and trust boundaries apply. The bounded
profile passed the four Android emulator configurations and development coverage
gates in the preserved dev.11 increment. Complete profile qualification remains pending.

`XmlSignatureCreator.createSameDocumentReferences` adds one final-child Signature
to an existing document and signs an ordered list of complete descendant
subtrees. Supply `XmlSameDocumentSignatureOptions` with an explicit
`XmlSameDocumentReferenceTarget` for each exact bare-ID URI and independent
`XmlElementLocation`, plus the ID registration policy. Targets must be distinct,
nonoverlapping and below the document element. The operation rejects existing
Signatures, duplicate IDs, root targets, Manifest targets and external or aliased
URIs. It does not fetch resources.

This development increment uses Exclusive C14N 1.0 without comments for SignedInfo
and every Reference, SHA-256 Reference digests and the existing RSA/ECDSA
signature methods. Its default target-construction cap is 16, subject also to the
operation's reference and work limits. Successful creation returns
`XmlCreatedSameDocumentSignature` only after final serialized self-verification.
This new success type expands the sealed `XmlSignatureCreation` result. Existing
exhaustive `when` expressions over that result must add an explicit
`XmlCreatedSameDocumentSignature` branch when recompiled. The selected existing
consumer compiled against dev.12 and was rejected against dev.13 for exactly that
missing branch; this is a source compatibility change. Reviewed existing JVM
member descriptors were retained in the inspected namespace, but complete binary
or behavioral backward compatibility is not claimed.
Verification still requires one explicit Reference witness covering the requested
payload. Partial references cannot be combined. The bounded dev.13 workload passed API 30/37 x86_64 debug/R8, independent XML signature verification and that snapshot's primary 95% line and 90% branch thresholds for the owned modules and aggregate.
Complete family and release qualification remain pending.

### Signing with a PKCS#12 (A1) private key

This example selects an RSA private-key entry and uses the creator's RSA-SHA256 default. Select the intended alias. The archive and entry use the same password. The helper closes its input stream even when loading fails and destroys the protection object's password copy. Since `source.use` closes the stream in the caller's context, invoke the helper on an I/O dispatcher when close can block. Clear the caller-owned `CharArray` in a `finally` block.

```kotlin
import java.io.InputStream
import java.security.KeyStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinxmlsigner.XmlSignatureCreation
import kotlinxmlsigner.XmlSignatureCreator

public suspend fun signFromPkcs12(
    xml: String,
    source: InputStream,
    alias: String,
    password: CharArray,
): XmlSignatureCreation = source.use { input ->
    withContext(Dispatchers.IO) {
        val store = KeyStore.getInstance("PKCS12")
        store.load(input, password)

        val protection = KeyStore.PasswordProtection(password)
        val entry =
            try {
                val selected = store.getEntry(alias, protection)
                check(selected is KeyStore.PrivateKeyEntry) { "A private key entry is required." }
                selected
            } finally {
                protection.destroy()
            }

        XmlSignatureCreator()
            .createEnveloped(
                xml = xml,
                privateKey = entry.privateKey,
                publicKey = entry.certificate.publicKey,
            )
    }
}
```

Keep the archive and password in application-controlled storage, and keep
both out of logs. Handle archive-loading failures and missing key entries in
the application. The entry's certificate supplies its public key. Apply your
own trust and profile policy when verifying the signed XML.

Archive support depends on the Android provider. The tested PBES2 archive
with PBKDF2-HMAC-SHA256 and AES-256-CBC loaded on the API 37 emulator in
debug and R8 builds. The same archive was rejected on the API 30 emulator
when the provider tried to unwrap the private key. Check compatibility with
the Android versions and PKCS#12 producers your application uses.

### Signing with an external signer

Use `XmlSignatureCreator.createEnvelopedWithSigner` when the signing key is
held outside the application or by a caller-owned security component.
Supply the expected public key, select an explicit
`XmlEnvelopedSignatureOptions.signatureAlgorithm`, and implement
`XmlExternalSigner` around the signing service or device.

The callback receives the selected algorithm and the bounded canonical
`SignedInfo` bytes. Apply that algorithm to those exact bytes. Return the
RSA signature octets or the ASN.1 DER form returned by JCA for ECDSA.
Keep the returned buffer stable until the creation call finishes. The
library verifies the completed document against the supplied public key
before returning signed XML.

The callback runs at most once per creation call. The application owns transport, credentials, timeouts and key authorization. Cancellation stops delivery of signed XML. A blocking provider or a remote service may already have performed the key operation. Handle retries and any remote side effects in the adapter. Ordinary callback failures produce a typed rejection. The Android API 30 and 37 debug/R8 checks used synthetic RSA and ECDSA signers.

## Same-document Manifest development API

`XmlSignatureCreator.createWithManifests` adds one signature to an unsigned
document. Supply `XmlManifestSignatureOptions` with independently located payloads,
ordered SignedInfo targets, and named Manifest declarations. Each declaration has
ordered payload or Manifest targets. Register the payload ID attributes and the
unqualified `Id` used by generated declarations in `XmlSignatureIdPolicy`.

The profile uses bare same-document IDs, SHA-256 reference digests, Inclusive
Canonical XML 1.0 for Manifest declarations, and Exclusive Canonical XML 1.0
for payload leaves and SignedInfo. It applies explicit depth, reference and
shared-work limits. On success, `XmlManifestSignatureCreation.Created` contains
the serialized XML after final signature and digest verification.

Use `XmlSignatureVerifier.verifyWithManifests` to evaluate this graph. Read the
`manifest` result alongside the direct signature and integrity states. Each
Manifest reference result includes its index path from SignedInfo. Required
payload coverage still comes from a complete direct SignedInfo reference.
Use a caller-supplied public key and apply the application's trust policy.

## Appending a second same-document signature

`XmlSignatureCreator.appendSameDocumentReferences` appends a second root-child
`Signature` to a document containing exactly one existing root-child signature.
Supply `XmlAppendSameDocumentSignatureOptions` with `newSignature` options and an
explicit `XmlPreservedSignatureRequirement`. The preservation requirement names
the existing signature location, its caller-supplied public key, and the payload
that one of its References must completely cover. The library does not discover
a verification key from `KeyInfo`.

Both signatures must use parameter-free Exclusive C14N 1.0 without comments,
SHA-256 Reference digests, and bare-ID References to nonroot XML subtrees outside
all signatures. Select the new signature algorithm explicitly from the supported
RSA/ECDSA methods. Its targets must be distinct and nonoverlapping. The old and
new signatures may sign the same target. Whole-document, external, nested,
`Object`, `KeyInfo`, and `Manifest` profiles are outside this append operation.

The operation verifies the existing signature and its required coverage before
signing, then independently verifies both signatures and every Reference in the
final serialized document. It also checks that the existing canonical
`SignedInfo` and decoded `SignatureValue` were preserved. It does not promise to
preserve the original XML serialization. Success returns
`XmlAppendedSameDocumentSignature`, including the final XML and separate final
locations for the old and new signatures. No borrowed preservation key is kept
in that result.

This operation does not create a countersignature, authenticate the identity of
either signer, combine partial References into payload coverage, or establish
certificate trust. To admit application content, verify the final document with
an explicit signature selection, key, and payload requirement.

The suspend operation uses the borrowed worker dispatcher. Keep the borrowed
keys stable until it returns. Cancellation propagates without a partial result;
typed rejections return no output XML. Canonical work is cumulative across
preservation, creation, and final verification. Known canonical replay,
fixed-width output, and final ID capacity are reserved before accessing the new
private key. Other bounded selection, namespace, or coverage work can still
reject later without returning XML. The separate `preservationReceiptLimits`
option controls preservation inspection work; it does not reset the operation's
canonical budget.

`XmlAppendedSameDocumentSignature` extends the sealed `XmlSignatureCreation`
result. Existing exhaustive `when` expressions must add an explicit branch when
recompiled and handle the preserved and new signature locations. Complete binary
and behavioral compatibility across previously compiled consumers remains
unqualified. The append method preserves the existing creation operations'
rejection of input documents that already contain a signature.
## Timestamp request development module

The optional `evidence-core` Android module is under qualification. Its
`TimestampRequestCodec` provides suspending DER encoding and decoding for a
bounded RFC 3161 version 1 request with SHA-256, SHA-384 or SHA-512. Supply an
already calculated digest and any required unpredictable nonce; retain those
expected values for future response validation. Optional policy and certificate
request fields are supported. This module uses Awesn1 core and its required
utilities through their Android variants.

`TimestampRequest` owns copies of digest/nonce bytes and returns copies from its
properties. The decoder captures bounded input before worker suspension. The
default wire/output ceiling is 16 KiB, constructed-tree depth is 8, nonce
magnitude is at most 32 bytes and policy text at most 128 characters. Callers
can reduce those budgets through `TimestampRequestLimits`. The native parser
materializes its byte-bounded tree before the separate depth check; these
budgets do not establish a measured memory or cancellation-latency ceiling.

SHA2 algorithm parameters are emitted absent; decoding also accepts validated
NULL parameters. Explicit DEFAULT FALSE, trailing data, unknown or duplicated
fields and extensions outside this request profile are rejected.
`TimestampRequestException.reason` supplies a safe rejection category without
the supplied values or native diagnostics. Native work runs on the selected
worker dispatcher with cancellation checks at its boundaries.

This request codec provides no hashing, nonce generation, network transport,
timestamp response validation, verified time evidence or certificate trust.
The main XML artifact does not depend on this optional module. It is not a
released timestamp or signature implementation.

## Timestamp response authentication development API

The same optional module now includes `TimestampResponseAuthenticator`. It
authenticates a bounded RFC 3161 response offline against the retained
`TimestampRequest`: CMS signature and content digest, ESSCertIDv2 signer binding,
TSA certificate purpose, message imprint, nonce, certificate-request flag and
requested or explicitly accepted policy. The initial profile supports SHA-256,
SHA-384 and SHA-512 with RSA PKCS#1 signatures or ECDSA on P-256, P-384 and P-521.
RSA keys must be 2048 through 8192 bits with an odd exponent of at least 3
and a maximum exponent length of 32 bits. CMS uses one signer. PSS, legacy ESS,
unsigned attributes and embedded revocation information are rejected as
unsupported by this increment.

An `AuthenticatedTimestampResponse` remains **untrusted**. Its certificate path,
revocation and time assessments are `NOT_ASSESSED`; neither a valid signature
nor a matching nonce establishes trusted time or freshness. Supplied signer
certificates are candidates, never trust anchors. A `TimestampRemoteResponse`
carries an unauthenticated remote status; treat its messages as untrusted text.
No network, system trust store, key store or replacement provider is used.

Response, certificate and accepted-policy inputs are bounded and copied before
worker suspension. The default response ceiling is 128 KiB; separate token,
TSTInfo, certificate, node, depth and attribute limits apply through
`TimestampResponseLimits`. Structural node/depth validation follows native
byte-bounded parsing; these limits do not promise a measured heap or deadline
ceiling. CPU work uses the selected worker dispatcher, with cancellation checks
around native operations and inside owned loops. Every evidence byte-array
getter returns a detached copy of the original authenticated bytes. Generation
time retains its exact fractional assertion separately from its lossy `Instant`
projection. `TimestampResponseException.reason` reports a structured rejection.

The preserved response increment passed its bounded functional matrix in API 30 and 37
x86_64 emulator consumers, in debug and R8 release configurations. That
41-source evidence snapshot passed full static analysis with
strict explicit API, production rules and blocking enabled warnings: zero
findings, resolution diagnostics or warnings. This analysis result does not
establish complete module or release qualification. ARM and physical-device
testing remain pending. It is not a released TSA client, certificate validator,
trusted timestamp service or advanced signature profile.

### Comparing an authenticated timestamp with a time boundary

Import `kotlinxmlsigner.evidence.certificate.compareTimeTo` to compare either an
`AuthenticatedTimestampResponse` or an `AuthenticatedEmbeddedTimestamp` with a
`kotlin.time.Instant`. For example, `token.compareTimeTo(signerExpiry)` returns
the order of the full signed generation time and the position of its accuracy
interval relative to the supplied expiry. The generation-time comparison retains
fractional digits beyond nanoseconds.

| Accuracy interval relative to the boundary | `accuracyWindowRelation` |
| --- | --- |
| Ends strictly before the boundary | `STRICTLY_BEFORE` |
| Starts at or after the boundary | `AT_OR_AFTER` |
| Starts before the boundary and reaches or crosses it | `SPANS_BOUNDARY` |
| The token omits the accuracy assertion | `ACCURACY_UNSPECIFIED` |

A signed zero accuracy gives a zero-width interval. Supply a boundary from the
intended signer's certificate or authenticated status evidence. Clock trust,
certificate trust and historical signature acceptance require their own checks.

## Offline certificate-path development API

The optional module's `OfflineTimestampPathAssessor.assess` accepts an
`AuthenticatedTimestampResponse`, a complete leaf-first path excluding its
anchor, explicit caller-supplied anchor certificates and a separate
`kotlin.time.Instant` validation date. It uses Android/JCA PKIX without system
roots, provider registration, a path builder or a network resolver. Full-precision
path-certificate validity checks precede the platform date projection. An anchor's
self-signature and validity interval are outside these path checks.

This bounded profile allows at most eight path certificates and eight anchors,
16 KiB per certificate and 128 KiB combined. Native byte-bounded parsing precedes
the separate depth 32 / node 4096 checks; these are acceptance limits, not measured
heap or latency guarantees. Path signatures support SHA-256/384/512 with RSA
PKCS#1 or ECDSA. Keys must satisfy the explicit RSA 2048..8192 / exponent policy or
exact P-256/P-384/P-521 parameters. PSS and unsupported anchor name/policy
constraints are rejected by this increment.

`OfflinePathResult.path` reports the path outcome, binds the original authenticated
evidence and caller date, and returns detached selected-anchor bytes on success.
Revocation and trusted-time axes remain `NOT_ASSESSED`; `isTrustedEvidence` and
`isXadesTimestampEligible` remain false even after `PATH_ACCEPTED`.

A historical 53-source Evidence snapshot passed 129 host path cases and 304 response regressions. Of the path cases, 107 also passed on API 30 and 37 x86_64 emulators in debug and R8 builds.

For a supplied CRL or OCSP response, the development API provides `OfflineCrlAssessor` and `OfflineOcspResponseAssessor`. For an embedded timestamp, `authenticateEmbedded` checks the token against its canonical input. `OfflineTimestampPathAssessor.assessEmbedded` checks the path, and `assessEmbeddedRevocation` binds supplied status evidence to positions in an accepted path. Applications still need the applicable historical validation policy to make a trusted-time or profile decision.

## OPC package verification development API

`OpcPackageVerifier` opens an app-owned file or an authorized Android
`content:` URI and discovers the package's linked signature parts. It
reads a bounded snapshot. The caller supplies the verification key and
chooses the signature candidate. An unsigned package has no candidates.

```kotlin
import android.content.Context
import android.net.Uri
import java.security.PublicKey
import kotlinxmlsigner.OpcPackageVerifier

public suspend fun readSignedPart(
    context: Context,
    document: Uri,
    expectedKey: PublicKey,
    requiredPartName: String,
): ByteArray? {
    val snapshot = OpcPackageVerifier().open(context, document)
    val candidate = snapshot.signatures().singleOrNull() ?: return null
    val result = snapshot.verify(candidate, expectedKey)
    return result.content?.copyWholePart(requiredPartName)
}
```

Choose the expected key and part name from your application's policy.
`integrity` and `rejection` distinguish a mismatch from an operation
that did not finish verification. `verifiedReferences()` reports whole
parts, canonical XML and relationship selections. `copyWholePart` returns
caller-owned bytes only for a whole part covered by the verified manifest.
The bytes come from the verified snapshot, and subsequent changes to the
source have no effect on them.

Signer trust, revocation, trusted time and profile conformance are
unassessed by this operation. Opening a URI uses the application's
existing grant and a bounded temporary copy in its private cache.
Cancellation is checked between I/O calls, so a stalled provider can
delay cancellation.

When the caller elects to use the document's key, call
`snapshot.verifyEmbeddedCertificate(candidate)`. This mode accepts one
direct X.509 certificate in `KeyInfo`. A successful result lets the
caller copy its exact DER through
`result.content?.copySignerCertificateDer()` for separate assessment.
The document supplies that certificate, and `KeyInfo` may be unsigned.
Use an independently chosen key with `verify(candidate, expectedKey)`
when your policy provides one.

For an offline path check, the optional evidence artifact provides
`OfflineCertificatePathAssessor`. Pass the copied signer DER as the
expected leaf, a caller-supplied leaf-first chain excluding its anchor,
explicit anchors, and a caller-chosen validation date. The path status
is separate from document integrity, revocation, and trusted time.

## OPC package creation development API

`OpcPackageSignatureCreator` writes a new archive with an RSA-SHA256
signature using caller-owned keys. Select whole parts and any relationship
IDs or types explicitly. Supply a verification key for every existing
signature when appending. The writer checks the new signature and the
preserved signatures before committing its output.

The Android constructor takes a `java.time.Instant`. The signed OPC
`SignatureTime` records the start of the UTC second containing that instant.
For example, `1969-12-31T23:59:59.999Z` becomes `1969-12-31T23:59:59Z`.
The writer accepts four-digit UTC years (0000 through 9999). Once signing
reaches the time check, an out-of-range year yields `SIGNING_REJECTED`.
Preservation key and part selection errors can take precedence. Year 0000 is a
writer compatibility boundary. Other consumers may reject it. The signature
protects this caller-supplied claim. It does not establish a trusted time.

Earlier builds could advance fractional pre-1970 times by one second on
Android API 30. This could even move a time just below year 0000 into the
accepted range. Newly created signatures for affected inputs can differ
or be rejected. This change does not rewrite existing signatures.

```kotlin
import java.io.File
import java.security.PrivateKey
import java.security.PublicKey
import java.time.Instant
import kotlinxmlsigner.OpcPackageSignatureCreation
import kotlinxmlsigner.OpcPackageSignatureCreator
import kotlinxmlsigner.OpcPackageSigningOptions
import kotlinxmlsigner.OpcPackageVerifier

public suspend fun signWordPart(
    input: File,
    outputDirectory: File,
    privateKey: PrivateKey,
    publicKey: PublicKey,
    claimedTime: Instant,
): OpcPackageSignatureCreation {
    val source = OpcPackageVerifier().open(input)
    return OpcPackageSignatureCreator().create(
        source = source,
        outputDirectory = outputDirectory,
        privateKey = privateKey,
        publicKey = publicKey,
        options = OpcPackageSigningOptions(
            partNames = listOf("/word/document.xml"),
            claimedTime = claimedTime,
        ),
    )
}
```

This example signs one part of an unsigned package. Applications that need
broader coverage must supply the parts and relationships required by their
policy. The claimed time is supplied by the caller. The output directory
must be app-owned, and the caller owns the resulting archive and its
operation directory.

## NF-e and NFC-e development API

Use `NfeFiscalSignatures.sign` with the operation, XML, key pair, and DER
certificate. The development scope covers standalone version 4.00 invoices for
models 55 and 65, cancellation event batches, and standalone number-range
inutilization requests. The signing call accepts an opaque Android Keystore
private key and verifies the generated XML before returning it.

Use `verifyIntegrity` with the expected operation and certificate to identify
the authenticated subtrees. The application owns certificate trust, revocation,
fiscal validation, and submission to the authority.

## Standalone fiscal document development APIs

| Document | Kotlin API | Standalone form |
| --- | --- | --- |
| CT-e 4.00, model 57 | `Cte400FiscalSignatures` | Normal road freight transport by a corporate issuer |
| MDF-e 3.00, model 58 | `Mdfe300FiscalSignatures` | Normal road transport of own cargo with a numeric corporate identifier |
| BP-e 1.00, model 63 | `Bpe100FiscalSignatures` | Normal road passenger transport by a corporate issuer |
| NF3e 1.00, model 66 | `Nf3e100FiscalSignatures` | Normal electricity billing at a single authorization site |
| NFCom 1.00, model 62 | `Nfcom100FiscalSignatures` | Normal emission and standard billing at a single authorization site |

The five standalone profiles above derive the access key's year and month
from the local date written in `dhEmi`. For example, `2026-10-31T23:30:00-03:00`
contributes `2610`, even though the corresponding UTC date is November 1.

Use a valid date in 2000–2099, uppercase `T`, time through whole seconds
(`00:00:00` to `23:59:59`) and a signed whole-hour offset from `-11:00` to
`+12:00`. Use ASCII digits. Both `+00:00` and `-00:00` are accepted.

This tightens earlier development builds. CT-e and MDF-e now reject `Z`,
fractional-hour offsets and years outside this range. All five profiles
reject lowercase `t`. An out-of-profile timestamp causes the profile's fiscal
exception with reason `INVALID_IDENTITY` during signing or integrity
verification. Set the local issue time and offset before signing. Changing
the signed `dhEmi` value invalidates the signature. The identity check
does not validate the full fiscal schema.

Call `sign` from a coroutine with the unsigned XML, the full expected access
key, the public and private keys, and the signer's DER end certificate.
The private key can stay in Android Keystore. These profiles use the
RSA-SHA1 signature format.

Use `verifyIntegrity` when you already have the expected access key and the
authorized signer's certificate. This example verifies a standalone BP-e.

```kotlin
import kotlinxmlsigner.fiscal.Bpe100FiscalSignatures
import kotlinxmlsigner.fiscal.BpeVerifiedXml

public suspend fun verifyBpe(
    signedXml: String,
    expectedAccessKey: String,
    signerCertificateDer: ByteArray,
): BpeVerifiedXml =
    Bpe100FiscalSignatures().verifyIntegrity(
        xml = signedXml,
        expectedAccessKey = expectedAccessKey,
        certificate = signerCertificateDer,
    )
```

The result binds the exact XML in `xml` to the signed information element
identified by `target`. Supplementary fields, including QR data outside the
target, remain unauthenticated. The application supplies the certificate
from its own trust policy and handles fiscal validation and submission.

The standalone readers were exercised on x86_64 Android API 30 and 37
emulators in debug and R8 release builds.

## AS4 envelope verification development API

Use `XmlAs4UserMessageVerifier.verify` with an independently authorized signer key, or `verifyWithPinnedCertificate` with the signer's certificate previously authorized by the receiver. Both require whole-element signature coverage of the SOAP 1.2 Body and ebMS Messaging header. The certificate operation also requires coverage of the matching X.509v3 token in the selected Security header.

The public API accepts a SOAP envelope. A `RequiresPayloadResolution` result identifies work still required for referenced payloads. Authenticate each required payload before use. The receiver owns signer authorization, freshness, replay and message correlation.

**Time API change.** Recompile consumers of `XmlAs4MessageIdentity.timestamp`.
Its getter now returns `kotlin.time.Instant`. Code that declares the old
`java.time.Instant` type must also update that type or convert at the application
boundary. Calling `timestamp.toString()` still compiles unchanged.

The [ebMS MessageInfo timestamp](https://docs.oasis-open.org/ebxml-msg/ebms/v3.0/core/os/ebms_core-3.0-spec-os.html)
is interpreted in UTC. Use `2026-11-24T13:00:00Z` or the equivalent value without
a zone. Both `+00:00` and `-00:00` also denote UTC. Nonzero offsets are rejected.
The reader accepts years 0001 through 9999 and up to nine fractional digits.
It treats `24:00:00` with an optional all-zero fraction as the following midnight.
For example, `9999-12-31T24:00:00Z` yields
`+10000-01-01T00:00:00Z`, outside the four-digit input range.

The previous Android API 30 reader rejected both numeric zero offsets, including
at the end of a day. API 37 accepted them. Both accepted year 0000, which is
now rejected under
[XML Schema 1.0](https://www.w3.org/TR/xmlschema-2/#dateTime). A signed creation
time alone does not establish freshness.

## National DPS 1.01 development API

Use `NfseDps101FiscalSignatures.sign` for a standalone ordinary DPS issued by
the service provider. Supply the full DPS identifier, the RSA key pair and the
end certificate in DER form. The private key can be an opaque Android Keystore
key. The profile accepts domestic numeric CPF and CNPJ identifiers and uses the
legacy RSA-SHA1 XML signature with a SHA-1 reference digest.

Use `verifyIntegrity` with the full expected DPS identifier and the pinned
certificate. The result binds the exact verified XML to its authenticated
`infDPS` element. The application owns certificate trust, fiscal validation and
submission. Authorized NFS-e and event documents use separate profiles.

The numeric CPF and CNPJ cases were exercised on x86_64 Android API 30 and 37
emulators in debug and R8 release builds.

## eSocial S-1000 development API

Use `EsocialS1000Signatures.sign` to sign a standalone S-1.3 S-1000 inclusion
event for a legal employer using its own application. Supply the exact event
identifier, the RSA key pair and the end certificate in DER form. The profile
accepts numeric and alphanumeric CNPJ bases. It signs the event document with
an empty Reference URI, RSA-SHA256 and Inclusive Canonical XML 1.0.

The expected identifier must match the event's `Id` exactly. Its 36 ASCII
characters consist of `ID1`, the eight uppercase letters or digits of the
employer base, six zeroes, a local date and time (`yyyyMMddHHmmss`) and a
five-digit sequence. Calendar validation accepts years 0001 through 9999
and times through 23:59:59. It assigns no time zone and provides no proof
of signing time.

Use `verifyIntegrity` with the expected event identifier and pinned certificate.
Read authenticated application data through the immutable `payload` result.
The application owns trust, authorization, event validation and submission.

The numeric and alphanumeric cases were exercised on x86_64 Android API 30
and 37 emulators in debug and R8 release builds.

## EFD-Reinf R-1000 development API

Use `EfdReinfR1000Signatures.sign` for offline signing of a standalone
v2_01_02 contributor-registration inclusion event. Supply the full event ID,
the RSA key pair and the end certificate in DER form. The signature covers
the event document with an empty Reference URI, RSA-SHA256 and Inclusive
Canonical XML 1.0.

Use `verifyIntegrity` with the expected ID and pinned certificate. The result
provides an immutable view of the authenticated event. Trust, contributor
authorization and current receiver acceptance are separate from the offline
signature verification.

The synthetic standalone cases passed on x86_64 Android API 30 and 37
emulators in debug and R8 release builds.

## XAdES signing and verification

Use `XmlXadesSignatureCreator.createClassicBes` or `createBaselineBb` to sign one identified child subtree. Supply the private key, its matching DER-encoded certificate and the expected payload location. The options specify the four generated IDs, signing time, MIME type and signature algorithm. The creator supports RSA-SHA256 and ECDSA-SHA256, including opaque Android Keystore keys. Register the unqualified `Id` attribute in the ID policy. A successful `Created` result contains the complete signed XML and copies of the canonical octets for the payload and signed properties.

Both creators take a signer-supplied `java.time.Instant` in
`XmlXadesSignatureOptions.signingTime`. The signed `SigningTime` uses UTC
years 0001 through 9999 and preserves nanoseconds. Whole seconds have no
fraction. Other values use three, six or nine digits. An out-of-range
instant fails the time check with `MALFORMED_VALUE`.

The creator does not compare this claim with the current clock. A verifier
can reject a future claim even when both signed references are intact.
Use independent time evidence when your policy requires it.

To receive XML, call `XmlXadesVerifier.verifyClassicBes` or `verifyBaselineBb` with the expected signing certificate and payload requirement. Read application content from `result.payload` when present. The result also reports integrity, reference coverage, profile status and certificate binding. A signing time in the XML is the signer's claim. Certificate trust, revocation and trusted time require separate assessment.

Baseline B-B inputs may include an optional `IssuerSerialV2` in the signed certificate reference. The verifier checks the certificate digest and compares a supported issuer name and serial with the supplied certificate. It handles common name, organization, country and ASCII domain components in its supported character repertoire. Other name forms can return `UNSUPPORTED`. A contradictory hint rejects the profile and withholds the payload even when the certificate digest matches.

A signed `DataObjectFormat` may describe the selected data reference using a plain-text `Description` of up to 1,024 UTF-16 code units. Place it before `MimeType` when both are present. Classic BES permits the description alone. Baseline B-B requires the MIME type. A blank or longer description yields `UNSUPPORTED`, as do the XML Schema instance hints `xsi:type`, `xsi:schemaLocation` and `xsi:noNamespaceSchemaLocation` on that element. On success, the verifier returns the signed data subtree as the payload.

### Inspecting a direct XAdES signature timestamp

`XmlXadesVerifier.inspectClassicTimestamp` and `inspectBaselineTimestamp` inspect one selected signature and its required data reference in a single verified XML snapshot. Use the Classic operation for the signed BES prerequisites and the Baseline operation for the signed B-B prerequisites. Both take the same XML, signer certificate DER, required payload location, signature selection and ID policy as the corresponding base verifier.

```kotlin
val inspection = XmlXadesVerifier().inspectBaselineTimestamp(
    xml = signedXml,
    signingCertificateDer = signerCertificateDer,
    requiredPayload = requiredPayload,
    idPolicy = XmlSignatureIdPolicy(listOf(XmlExpandedName("", "Id"))),
)
val observation = inspection.directTimestamp
val tsaPath = when (observation) {
    is XmlXadesDirectTimestamp.Captured -> {
        val token = TimestampResponseAuthenticator().authenticateEmbedded(
            observation.input.copyTokens().single(),
            observation.input.copyCanonicalInput(),
            allowedTimestampPolicies,
            listOf(tsaSignerDer),
        )
        OfflineTimestampPathAssessor().assessEmbedded(
            token, tsaPathLeafFirst, trustedTsaAnchors, evaluationTime,
        )
    }
    is XmlXadesDirectTimestamp.NotCaptured -> null
}
```

The example uses the separate Evidence module with caller-supplied policy OIDs, TSA certificate, leaf-first path, anchors and evaluation time. The path result retains its own status. For the XML signer's path and historical status, use the certificate returned by `observation.copySigningCertificateDer()` in the captured branch. For a withheld input, inspect `disposition`, `reasonCode` and `inspection.signedPrerequisites`.

The capture requires intact references, the signed certificate binding and coverage of the caller's requested payload. It supports one direct SignatureTimeStamp with one encapsulated token. The XML signer certificate input is limited to 16,384 DER bytes. The encapsulated token is limited to 65,536 decoded bytes and its XML Base64 text to 131,072 characters, including whitespace. Configured XML parsing limits also apply. A missing unsigned wrapper and a present empty wrapper have distinct dispositions. A captured token is untrusted input. The immutable result contains the signed conditions, signature, certificate and data-coverage findings. It issues no application payload or trusted-time verdict. Use explicit trust anchors, applicable offline revocation data and a validation policy when assessing the signer or TSA. Use the matching base verifier for ordinary BES or B-B content admission.

### Reading embedded Baseline validation data

Use `XmlXadesVerifier.inspectBaselineEvidenceValues` when the selected signature contains one direct signature timestamp and may carry embedded certificates or revocation data. Supply the expected XML signing certificate, payload requirement and signature selection. Read the authenticated application content from `signedPayload` when present. The data in `directValidationData` comes from the selected signature's unsigned properties. In a captured timestamp, `directTimestamp.input.validationData` comes from the validation container immediately following that timestamp.

Treat both sets of embedded values as candidates. Authenticate the token against its captured canonical input, then evaluate each certificate path and its revocation evidence against the appropriate time and independently supplied trust anchors. Establishing B-LT also requires the applicable profile and evidence policy.

### Inspecting ordered signature timestamps

`XmlXadesVerifier.inspectClassicTimestamps` and `inspectBaselineTimestamps` accept the same selected signature, signer certificate, payload requirement and ID policy as the corresponding single-property operation. Their result includes the signed prerequisites. A captured result supplies one input per direct SignatureTimeStamp, in document order. Each input carries its effective canonicalization algorithm URI, inclusive namespace prefix set when applicable, canonical SignatureValue bytes and one encapsulated token. The captured result returns a detached copy of the signature-bound signer certificate.

```kotlin
val result = verifier.inspectBaselineTimestamps(xml, signerDer, payload, idPolicy = ids)
if (result is XmlXadesTimestamps.Captured) {
    val authenticator = TimestampResponseAuthenticator()
    val authenticated = result.inputs.map { input ->
        authenticator.authenticateEmbedded(
            tokenDer = input.copyTokens().single(),
            canonicalInput = input.copyCanonicalInput(),
            acceptedPolicies = acceptedTsaPolicies,
            signerCertificates = tsaCertificates,
        )
    }
    // Use each authenticated token with the application's offline certificate-path policy.
}
```

The operation accepts one to eight direct SignatureTimeStamp properties with one encapsulated token per property. The signing certificate DER is limited to 16,384 bytes. Each token is limited to 131,072 XML text characters and 65,536 decoded bytes. Classic applies Canonical XML 1.0 without comments when a property omits the method. Baseline rejects an omitted method. For exclusive canonicalization, `inclusiveNamespacePrefixes` contains the effective prefix names and is empty for an absent or empty PrefixList. For inclusive algorithms it is null.

A failed prerequisite, an unsupported representation, an invalid property or an exhausted processing budget withholds the entire collection. Signature and reference processing and all captured properties share one cumulative canonical byte budget. XMLTimeStamp is unsupported in both families. Multiple tokens in a property are unsupported in Classic and rejected in Baseline. `XmlXadesTimestamps.NotCaptured` exposes the disposition, reason code and signed prerequisites. Once the signed prerequisites match, the singular operations continue to report `MULTIPLE_TIMESTAMP_PROPERTIES` for an evaluated container consisting solely of multiple direct SignatureTimeStamp properties.

The example uses the optional Evidence module for token authentication and checks each token against its own canonical input. Application content admission, trusted time, revocation and a complete named-profile verdict require their corresponding checks.

## XAdES Classic validation reference times

Call `XmlXadesVerifier.inspectClassicValidationRefs` with the expected signer
certificate and payload requirement. Check `signedPrerequisites` and use
the returned protected payload for application data. The separate
`observation` describes unsigned properties.

- `NotExamined` means the signed prerequisites or payload coverage did
  not qualify for capture.
- `Absent` means neither complete reference property was present.
- `Rejected` gives the reason the reader could not capture the references.
- `Captured` provides the reference lists. The CRL `issueTime` is a
  nullable `java.time.Instant` and is null when the CRL identifier is absent.
  Each captured OCSP reference has a `producedAt` of type `java.time.Instant`.

Treat captured times as unsigned claims. Check them against independently
authenticated revocation evidence before relying on them.

When the reader reaches a time field, it limits the accumulated XML text
to 64 UTF-16 code units before trimming surrounding whitespace. Exceeding
the limit yields `LIMIT`. Use `yyyy-MM-ddTHH:mm:ss`, an optional fraction
of one to nine digits and either uppercase `Z` or a numeric offset up to
±14:00. The year range 0001–9999 applies to local input. Converting to UTC
can cross into year 0000 or 10000. For example, `0001-01-01T00:00:00+14:00`
represents `0000-12-31T10:00:00Z`. End-of-day notation (`24:00:00`),
leap seconds and missing zones yield `MALFORMED`.

## ASiC container verification

Open the container with `AsicPackageVerifier.open` and the expected `AsicPackageKind`. Call `verify` on the returned package with independently configured signer keys. Check the package-level `rejection` first. On an operation failure the result lists can all be empty. Then inspect rejected documents, per-signature results and uncovered payloads. Read a required whole payload through the selected signature's verified content. The `BASELINE_LAYOUT` mode checks additional container layout rules. Signer trust and the XAdES level need separate assessment.

## OpenDocument package signing

Use `OdfPackageSignatureCreator.create` to add a single RSA-SHA256 XMLDSig
signature to an unsigned ODF 1.4 text (`.odt`) or spreadsheet (`.ods`) package.
Supply the source file, an app-owned destination directory, an RSA private-key
handle and its matching X.509 leaf certificate. An Android Keystore key works
without exporting its private bytes.

The operation returns a new `signed.odt` or `signed.ods` in a unique child directory. The caller owns the output. Use `OdfPackageVerifier.verify` with an independently selected public key. On `OdfPackageVerification.Authenticated`, inspect `members` for the signed representation. `copyExactMember(name)` returns original member bytes only for raw-octet coverage. XML canonicalization authenticates the canonical representation. ZIP layout and certificate trust are separate from member integrity.

## License

Original project work is licensed under [Apache-2.0](LICENSE). Dependencies and
other third-party materials retain their own licenses and applicable notices.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution and provenance requirements.
