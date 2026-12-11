# Licenses and provenance

The four oracle Kotlin sources, PowerShell tooling and matrix definitions are
original KotlinXmlSigner development code under the repository's Apache-2.0
license. Fixtures in the matrix are synthetic definitions, not user documents.
The package contains no captured document, generated signature or key material.

`xmlsec-4.0.4-LICENSE.txt` and `xmlsec-4.0.4-NOTICE.txt` are byte-exact copies of
the `META-INF/LICENSE` and `META-INF/NOTICE` entries in the pinned Apache Santuario
`org.apache.santuario:xmlsec:4.0.4` JAR. They preserve the upstream notice and the
Apache license. The artifact's embedded POM declares the Apache license.

The pinned `org.jetbrains.kotlin:kotlin-stdlib:2.4.21` POM declares Apache-2.0;
the upstream project is JetBrains Kotlin, https://github.com/JetBrains/kotlin.
The runtime JAR has no embedded LICENSE/NOTICE entry. `Apache-2.0.txt` supplies the
license text from this repository; no absent notice was fabricated. The source
provenance manifest binds the locally inspected upstream POM metadata and exact
JAR hashes. No upstream JAR, sources archive or tool binary is vendored here.

Runtime artifacts remain development-only and separately resolved by the owning
build with locks and checksum verification. This package adds neither a product
dependency nor a cryptographic provider.
