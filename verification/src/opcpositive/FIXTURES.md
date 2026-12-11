# OPC interoperability fixtures

SPDX-License-Identifier: Apache-2.0

The four inputs identified by the contract are synthetic. The PKCS#12
contains a disposable RSA-2048 test key with the password `fixture-only`.
The unsigned archive contains two synthetic XML parts. Stock JDK XMLDSig
produced and validated the independent package signature. That package
uses SHA-384 and SHA-512 digests over canonical XML parts with different
comment policies. The unrelated certificate comes from the repository's
synthetic OPC certificate fixtures.
