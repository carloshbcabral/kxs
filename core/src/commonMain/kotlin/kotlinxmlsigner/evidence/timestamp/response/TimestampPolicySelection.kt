package kotlinxmlsigner.evidence.timestamp.response

/**
 * Captures a requested RFC 3161 policy and the permitted policies for a returned or embedded token.
 * An explicit request alone permits only that policy. Omitting the request requires an allowlist.
 */
internal class TimestampPolicySelection(
    requestedPolicy: String?,
    acceptedPolicies: Set<String> = emptySet(),
) {
    /** Normalized identifier sent with the request when explicit. */
    val requestedPolicy: String? = requestedPolicy?.let(ResponseBinding.Companion::canonical)
    private val allowed: Set<String>

    /** Immutable normalized identifiers admitted on the response and revalidation. */
    val acceptedPolicies: Set<String>
        get() = allowed.toSet()

    init {
        if (acceptedPolicies.size > ACCEPTED_POLICIES) {
            rejectResponse(TimestampResponseRejection.POLICY_LIMIT)
        }
        val policies = linkedSetOf<String>()
        var visited = 0
        for (value in acceptedPolicies) {
            if (++visited > ACCEPTED_POLICIES) {
                rejectResponse(TimestampResponseRejection.POLICY_LIMIT)
            }
            policies.add(ResponseBinding.canonical(value))
        }
        val requested = this.requestedPolicy
        when {
            requested == null && policies.isEmpty() ->
                rejectResponse(TimestampResponseRejection.POLICY_MISMATCH)
            requested != null && policies.isEmpty() -> policies.add(requested)
            requested != null && requested !in policies ->
                rejectResponse(TimestampResponseRejection.POLICY_MISMATCH)
        }
        allowed = policies
    }
}
