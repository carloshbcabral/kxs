package kotlinxmlsigner

import java.util.Collections

/** Result of verifying an ebMS UserMessage in the bounded SOAP 1.2 envelope profile. */
public sealed interface XmlAs4UserMessageVerification {
    /** Exact Messaging and Body projections for the supported in-envelope payload forms. */
    public class Authenticated
    internal constructor(
        /** Parsed metadata read only from the authenticated Messaging element. */
        public val metadata: XmlAs4UserMessageMetadata,
        /** Complete protected Messaging header. */
        public val messaging: XmlProtectedPayload,
        /** Complete protected SOAP Body, which may be empty. */
        public val body: XmlProtectedPayload,
        /** Whether the message declared the complete Body as a payload part. */
        public val bodyForm: XmlAs4BodyForm,
    ) : XmlAs4UserMessageVerification

    /** Authenticated references requiring separate payload selection and integrity verification. */
    public class RequiresPayloadResolution
    internal constructor(
        requirements: List<XmlAs4PayloadRequirement>,
    ) : XmlAs4UserMessageVerification {
        /** References in declaration order. The operation has not resolved related resources. */
        public val requirements: List<XmlAs4PayloadRequirement> =
            Collections.unmodifiableList(ArrayList(requirements))
    }

    /** Closed failure categories. A rejection carries no payload or metadata. */
    public enum class Rejected : XmlAs4UserMessageVerification {
        /** Both complete parts could not be admitted by the SOAP verifier for the supplied key. */
        SOAP_AUTHENTICATION,
        /** The protected Body belongs to a SOAP version outside this envelope profile. */
        SOAP_VERSION,
        /** The Messaging header lacks the required SOAP mustUnderstand signal. */
        MESSAGING_HEADER,
        /** Expected one direct UserMessage with the supported ebMS structure. */
        USER_MESSAGE_STRUCTURE,
        /** Required authenticated metadata does not have a supported representation. */
        INVALID_METADATA,
        /** PayloadInfo or its PartInfo declarations do not identify supported payload forms. */
        PAYLOAD_DECLARATION,
        /** A nonempty Body had no corresponding recognized payload declaration. */
        UNDECLARED_BODY,
        /** The Body contains a SOAP Fault or an encrypted payload that needs other handling. */
        UNSUPPORTED_BODY_CONTENT,
        /** An authenticated XML inspection exceeded its bounds. */
        PAYLOAD_READ_LIMIT,
    }
}

/** The admitted relationship between the signed Body and ebMS payload declarations. */
public enum class XmlAs4BodyForm {
    /** Exactly one PartInfo declares the complete Body through omission of href. */
    DECLARED_WHOLE_BODY,
    /** The signed Body is empty and no payload part was declared. */
    EMPTY_UNDECLARED_BODY,
}

/** An authenticated declaration of a resource outside the supported whole-Body selection. */
public class XmlAs4PayloadRequirement
internal constructor(
    /** Kind of payload selection or resolution still needed. */
    public val kind: XmlAs4PayloadRequirementKind,
    /** Exact canonical URI string from the signed declaration. */
    public val href: String,
)

/** Kinds of payload follow-up that require independent processing. */
public enum class XmlAs4PayloadRequirementKind {
    /** Requires exact MIME Content-ID resolution and the relevant attachment integrity proof. */
    MIME_CONTENT_ID,
    /** Requires exact identification of a fragment within the protected Body. */
    BODY_FRAGMENT,
    /** Requires an authorized resource identity and independent content integrity proof. */
    EXTERNAL_RESOURCE,
}
