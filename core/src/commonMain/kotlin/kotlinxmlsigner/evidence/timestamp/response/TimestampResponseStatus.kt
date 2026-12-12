package kotlinxmlsigner.evidence.timestamp.response

/** RFC3161 response statuses; remote statuses never authenticate evidence. */
internal enum class TimestampResponseStatus {
    /** A token was granted. */
    GRANTED,
    /** A token was granted with modifications; correlation checks still apply. */
    GRANTED_WITH_MODIFICATIONS,
    /** The request was rejected. */
    REJECTION,
    /** No token is available yet; no retry is performed. */
    WAITING,
    /** Remote revocation warning without an authenticated token. */
    REVOCATION_WARNING,
    /** Remote revocation notification without an authenticated token. */
    REVOCATION_NOTIFICATION,
}

/** Recognized PKIFailureInfo named bits, represented without untrusted free-form diagnostics. */
internal enum class TimestampFailureInfo {
    /** Unsupported algorithm, bit0. */
    BAD_ALGORITHM,
    /** Unsupported request, bit2. */
    BAD_REQUEST,
    /** Incorrect submitted data, bit5. */
    BAD_DATA_FORMAT,
    /** TSA time source unavailable, bit14. */
    TIME_NOT_AVAILABLE,
    /** Requested policy unavailable, bit15. */
    UNACCEPTED_POLICY,
    /** Requested extension unavailable, bit16. */
    UNACCEPTED_EXTENSION,
    /** Additional information unavailable, bit17. */
    ADDITIONAL_INFO_NOT_AVAILABLE,
    /** TSA processing failure, bit25. */
    SYSTEM_FAILURE,
}

/** This increment performs authentication only; none of these evidence assessments is implied. */
internal enum class TimestampAssessment {
    /** No path, revocation or temporal acceptance assessment was performed. */
    NOT_ASSESSED,
}
