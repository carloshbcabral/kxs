# Signed-reference transform fixtures

These synthetic XML documents, public SPKI keys, and binary fixtures
are project test data distributed under Apache-2.0. Their ordered
expectations and SHA-256 digests are recorded in the adjacent
contract. The fixtures contain no private keys or production data.

The independent DOM XMLDSig provider in JDK 27+35 generated and
checked the ordinary XPath Filter 2 and Base64 signatures with
secure validation enabled. The classic XPath fixtures used the stock
Temurin 25.0.5.1+2 policy. Fresh generation uses transient signing
keys, so the checked-in snapshot is the reproducible input.

The two reverse-ordered Filter 2 documents exercise a provider
difference. The stock JDK 27 Filter 2 implementation produced the
whole-content digest. The standards vector instead supplies the
partial digest for that clause order. The classic XPath fixture
independently corroborates the partial digest. Both documents carry
a valid SignatureValue. Only the standards vector includes a digest
consistent with sequential Filter 2 clause processing.

The malformed Base64 XML links a previously signed synthetic
reference to text outside the admitted lexical profile. The numeric
budget case uses the eleven decoded bytes in the fixed binary
fixture. The three fixture families check verification and XML
payload admission separately.
