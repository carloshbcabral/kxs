package kotlinxmlsigner

/** A caller-owned implementation that signs bounded canonical SignedInfo bytes. */
// This caller-implemented contract is intentionally public. Review if the adapter becomes internal.
@Suppress("LibraryEntitiesShouldNotBePublic")
public fun interface XmlExternalSigner {
    /**
     * Signs the exact [signedInfo] bytes with [algorithm]. Return RSA signature octets or the JCA
     * ASN.1 DER representation of ECDSA. The response buffer must remain stable until this
     * operation has returned. The library never requests private-key material.
     */
    public suspend fun sign(algorithm: XmlSignatureAlgorithm, signedInfo: ByteArray): ByteArray
}
