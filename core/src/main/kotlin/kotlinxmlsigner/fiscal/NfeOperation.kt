package kotlinxmlsigner.fiscal

import kotlinxmlsigner.internal.fiscal.NfeCancellationTarget
import kotlinxmlsigner.internal.signatureinput.signatureInputCopy

/** The document model declared in the signed fiscal data. */
public enum class NfeModel {
    /** Electronic invoice, model 55. */
    NFE,
    /** Consumer electronic invoice, model 65. */
    NFCE,
}

/** Expected identity of one ordinary cancellation event, code 110111. */
public class NfeCancellationEvent(
    /** The associated invoice access key, including its check digit. */
    public val accessKey: String,
    /** The expected invoice model encoded in the key. */
    public val model: NfeModel,
    /** The event sequence declared in the signed information. */
    public val sequence: Int,
)

/** Inclusive invoice number range within one series. */
public class NfeNumberRange(
    /** Invoice series declared in the request. */
    public val series: Int,
    /** First number to void, inclusive. */
    public val firstNumber: Int,
    /** Last number to void, inclusive. */
    public val lastNumber: Int,
)

/** The expected fiscal operation and the identity supplied by the application. */
public sealed interface NfeOperation {
    /** A standalone NF-e or NFC-e version 4.00 invoice. */
    public class Invoice(
        /** The exact expected access key, including its check digit. */
        public val accessKey: String,
        /** The expected fiscal model. */
        public val model: NfeModel,
    ) : NfeOperation

    /** One envelope of ordinary cancellation events in exactly the supplied order. */
    public class CancellationBatch(events: List<NfeCancellationEvent>) : NfeOperation {
        /** Privately copied immutable list containing between one and twenty events. */
        public val events: List<NfeCancellationEvent> =
            signatureInputCopy(
                    values = events,
                    maximumEntries = NfeCancellationTarget.MAX_EVENTS,
                    inputName = "events",
                    validate = {},
                )
                .also {
                    require(it.isNotEmpty()) { "At least one cancellation event is required." }
                }
    }

    /** A standalone version 4.00 request to void a range of invoice numbers. */
    public class Inutilization(
        /** The two-digit issuance state code. */
        public val stateCode: String,
        /** The two-digit year in the request. */
        public val year: String,
        /** The issuer's numeric or alphanumeric CNPJ as declared in the request. */
        public val cnpj: String,
        /** The expected invoice model. */
        public val model: NfeModel,
        /** The series and inclusive interval declared in the signed request. */
        public val range: NfeNumberRange,
        /** The authority environment code in the request, 1 or 2. */
        public val environment: String,
    ) : NfeOperation
}
