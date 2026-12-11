# Optional O‘zMSt integration prerequisites

This local integration-readiness review is based on EJBCA CE main
`a46c89e0c6b670c3c4a1cf267380abf1ae181424` and the independent Java provider
code `66a2612c6e09edc049eda3e76a8952f4e58a72b5`. It adds prerequisite tests only;
it does not implement enrollment, certificate issuance, PFX storage or deployed
EJBCA support. The separate repository is outside Styx. No Styx code, source PDF,
production parameter mapping or ASN.1 encoding is copied or invented.

## Edition and deployment scope

Keyfactor's September 2026 EJBCA Community 9.6 release notes state that HSM
Crypto Tokens require Enterprise Edition. Therefore an open-source CE experiment
must start with the supported software-key path; the presence of token interfaces
or bundled JAR classes does not establish that an HSM backend is available in CE.
Do not propose a PKCS#11 configuration or bypass the edition boundary as a working
CE integration. The current repository README positions CE for learning/testing;
this review does not make a production deployment recommendation.

Source: https://docs.keyfactor.com/ejbca/latest/ejbca-community-9-6-release-notes

## Source integration points

At the pinned source revision:

- `modules/cesecore-common/src/org/cesecore/certificates/certificate/request/PKCS10RequestMessage.java:170`
  obtains the request public key via BC's `JcaPKCS10CertificationRequest`.
  Its verify method at lines 425–438 creates a ContentVerifierProvider and checks
  the request signature. An OID registration alone cannot supply an encoded
  public key or the corresponding verifier/profile.
- The same class uses KeyFactory and X509EncodedKeySpec for alternate request
  keys. Key decoding and CSR signature interpretation need documented ASN.1.
- `lib/bcprov-jdk18on-1.84.jar`, `bcpkix-jdk18on-1.84.jar` and
  `bcutil-jdk18on-1.84.jar` pin the application's BC release. Replacing only a JCA
  algorithm name is insufficient; provider/operator/key-converter compatibility
  must be validated together and packaged with the server's actual dependencies.
- AlgorithmConstants and AlgorithmTools are supplied by
  `lib/x509-common-util-5.11.1.jar` in package
  `com.keyfactor.util.crypto.algorithm`; SoftCryptoToken is supplied by
  `lib/cryptotokens-impl-4.1.0.jar`. Those are dependency integration boundaries,
  not missing Java source files to recreate inside the CA application.

The explicit algorithm 1 provider has in-memory numerical key wrappers and an
explicit S-box/control spec. Its keys deliberately return no X.509/PKCS#8 encoding,
its names have no AlgorithmIdentifier mapping, and its profile requires explicit
initialization. That is a useful arithmetic/JCA milestone, not a CSR capability.

## Executed prerequisite tests

`OzmstPkiReadinessTest.java` is a standalone JUnit 4 review test, not a production
module. It loads the mandatory shared 40-record derived corpus and uses its first
no-session record as the exact-signature control. It tests:

1. Exact raw JCA signature and message sign/verify with an explicit profile.
2. Actual BC 1.84 operator/ContentSigner builders reject the prototype names
   rather than invent signature OIDs.
3. Prototype key encoding and KeyFactory are unavailable, and request-info
   encoding rejects the absent SPKI. The PKCS#10 builder constructor is lazy;
   testing only its constructor would not establish this boundary. An Ed25519
   control ContentSigner forces the encoding path and produces no O‘zMSt CSR.
4. An existing Ed25519 CSR builds, encodes, decodes its public key and verifies;
   an altered signature rejects using the same mixed provider/operator runtime.

All four tests pass on Windows JDK 17 with Java 8 API targeting. This establishes
prerequisite behavior with the bundled operator jars, not an EJBCA build, server
startup, API enrollment, issued certificate or all-algorithm compatibility.
No application server, CA, credential or token was created.

Compile this file with the independently built core/provider classes first on
the classpath, followed by the pinned bcpkix/bcutil jars and JUnit 4/Hamcrest. Run:

```text
java -Dozmst.fixture=/absolute/path/ozmst286-alg1-be-java.vec -cp <review-classes-and-dependencies> org.junit.runner.JUnitCore org.ozmst.review.OzmstPkiReadinessTest
```

Use each platform's classpath separator and shell quoting. The separate roadmap
workspace records exact commands, source/dependency hashes and native evidence.
The tests use derived nonproduction fixture keys; they do not publish or import
real private keys.

## Work still required

Establish authoritative numerical parameter-to-OID bindings and the ASN.1
parameters, public/private key encodings, signature representation, digest and
signature AlgorithmIdentifiers. Then implement BC key converters/factories and
operator mappings under that documented profile, preserving prototype names and
existing GOST behavior. Add rejection tests for inconsistent/unsupported profiles.

Extend the actual algorithm/key utility dependency and CA profile/UI validation
through reviewed extension points. Validate software key generation, PKCS#8/PFX
round-trips, PKCS#10 proof of possession, certificate issuance/chain verification
and independent OpenSSL/BC interoperability before advertising enrollment support.
Run the applicable module and system suites on the supported server/runtime stack.
HSM integration requires a separate available backend/edition and actual device
mechanism/profile/hardware evidence. No upstream discussion, acceptance, publication
or contribution agreement has been made by this local review.

## Recorded native prerequisite evidence

The four PKI prerequisite tests also pass on native Linux JDK 17.0.21.1+2,
with three child processes rejecting changed signature, malformed key and
truncated fixtures. The fresh canonical source audit covers 3,886 EJBCA and
2,284 SignServer regular files, unchanged after testing. Verified revisions:
EJBCA f85a4d106945dadc00af616e2ac897b843a45d2e and SignServer
73109b33acad2def9220039626573ebc643e0a98. Retained native root:
`/var/tmp/ozmst-keyfactor-readiness.eCtDEJ`. Source/dependency hashes and precise
scope are in the roadmap workspace's interop/keyfactor-pki-readiness-validation.json.
These are prerequisite tests, not complete application builds or server workflows.
