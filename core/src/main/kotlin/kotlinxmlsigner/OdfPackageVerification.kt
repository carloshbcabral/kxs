package kotlinxmlsigner

import kotlinxmlsigner.internal.collections.snapshotList
import kotlinxmlsigner.internal.odf.OdfPackageSnapshot

/** The outcome of package admission followed by whole-document signature verification. */
public sealed interface OdfPackageVerification {
    /** The verified inventory and its authenticated representations, in SignedInfo order. */
    public class Authenticated
    internal constructor(private val snapshot: OdfPackageSnapshot, members: List<Member>) :
        OdfPackageVerification {
        /** The admitted package's authenticated media type, if it declares one. */
        public val mediaType: String?
            get() = snapshot.mediaType

        /** The exact case-sensitive ZIP names and the representation verified for each. */
        public val members: List<Member> = snapshotList(members)

        private val exactNames =
            members.filter { it.canonicalizationUri == null }.map { it.name }.toSet()

        /**
         * Returns a new copy of the authenticated octets for the exact ZIP [name], if covered as
         * raw octets. Returns null for canonical XML projections or absent names. Uses the owned
         * snapshot without reopening the source.
         */
        public fun copyExactMember(name: String): ByteArray? =
            if (name in exactNames) snapshot.copyPart(name) else null
    }

    /** The signature's coverage of one admitted ZIP file. */
    public class Member
    internal constructor(
        /** Exact case-sensitive ZIP name. */
        public val name: String,
        /** The canonicalization algorithm URI, or null when the actual octets were signed. */
        public val canonicalizationUri: String?,
    )

    /** The reason OpenDocument package admission stopped. */
    public enum class PackageRejected : OdfPackageVerification {
        /** The archive exceeded its compressed-size limit. */
        WIRE_LIMIT,
        /** The archive exceeded its ZIP entry-count limit. */
        ENTRY_LIMIT,
        /** An archive member exceeded its individual expanded-size limit. */
        PART_LIMIT,
        /** The archive exceeded its aggregate expanded-size limit. */
        TOTAL_LIMIT,
        /** Invalid ZIP data or an I/O failure while reading the source. */
        INVALID_ARCHIVE,
        /** The platform denied access needed for verification. */
        OPERATION_ACCESS_DENIED,
        /** An entry uses a compression method outside the admitted profile. */
        UNSUPPORTED_COMPRESSION,
        /** A ZIP name is outside the admitted package-name grammar. */
        UNSUPPORTED_PART_NAME,
        /** ZIP names repeat or conflict as file and directory paths. */
        CONFLICTING_PART_NAMES,
        /** The decoded bytes disagree with declared ZIP entry data. */
        INCONSISTENT_PART_DATA,
        /** The package has no conventional `META-INF/manifest.xml`. */
        MISSING_MANIFEST,
        /** Metadata could not be read as bounded XML. */
        INVALID_METADATA_XML,
        /** The manifest's required XML structure or declarations were rejected. */
        INVALID_MANIFEST,
        /** The manifest version is outside the supported OpenDocument 1.4 profile. */
        UNSUPPORTED_MANIFEST_VERSION,
        /** The manifest file declarations disagree with the package inventory. */
        MANIFEST_MEMBERSHIP,
        /** The package declares encryption outside this verifier's profile. */
        ENCRYPTION_UNSUPPORTED,
        /** The `mimetype` entry has an invalid local ZIP header or media type. */
        INVALID_MIMETYPE,
        /** The `mimetype` entry and manifest root declaration disagree. */
        MIMETYPE_MISMATCH,
        /** The ZIP contains metadata outside the recognized profile. */
        UNSUPPORTED_METADATA_ENTRY,
        /** The conventional document signature file has the wrong XML container. */
        INVALID_SIGNATURE_CONTAINER,
        /** The signature container version is outside the supported profile. */
        UNSUPPORTED_SIGNATURE_VERSION,
    }

    /** The reason signature verification stopped after package admission. */
    public enum class SignatureRejected : OdfPackageVerification {
        /** The package has no document signature. */
        MISSING_SIGNATURE,
        /** The document-signature container has multiple signatures. */
        MULTIPLE_SIGNATURES_UNSUPPORTED,
        /** The document signature structure or a cryptographic algorithm was rejected. */
        SIGNATURE_STRUCTURE,
        /** A reference cannot be interpreted as a supported package member. */
        UNSUPPORTED_REFERENCE,
        /** A member transform is outside the admitted canonicalization profile. */
        UNSUPPORTED_TRANSFORM,
        /** The references omit, repeat, or add files relative to the admitted inventory. */
        INCOMPLETE_INVENTORY,
        /** The signed information could not be verified with the caller's key. */
        SIGNATURE_MISMATCH,
        /** A package member's digest differed in its declared representation. */
        MEMBER_DIGEST_MISMATCH,
        /** An XML or signature-processing budget was exceeded. */
        MEMBER_INPUT_LIMIT,
    }
}
