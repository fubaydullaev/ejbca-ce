# Candidate Ozmst profile evidence checks

This shared tool does not install a national parameter table or register a
production OID. It inspects local public DER/PEM certificate and CSR metadata
and compares it to an explicitly provided candidate profile. No private keys,
certificate subject values, public-key bytes or signature bytes are printed.
The checker does not contact the network or verify signatures or trust chains.

Run the synthetic tests:

    python -B contrib/ozmst-profile/test_profile_evidence.py

Inspect a public PKCS#10 or X.509 sample (choose its actual type):

    python -B contrib/ozmst-profile/profile_evidence.py --kind csr --sample sample.csr
    python -B contrib/ozmst-profile/profile_evidence.py --kind certificate --sample sample.cer

Provide `--profile path/to/profile.json` to check explicitly supplied numerical
parameters and, optionally, compare the sample's encoding. The file must
contain `source` (authority, document, reference strings), `curve` (oid, p,
a, b, q, gx, gy unsigned hex strings, h integer), `hash` (oid, sbox_hex:
128 explicit K1..K8 bytes), optionally `cipher` with the same fields,
`signature_profile_oid`, and `pki` with separate `public_key` and `signature`
entries. Each PKI entry specifies `oid`, `parameter_der` (complete lowercase
hex DER, or JSON null for absent), `encoding` (raw, octet_string, or
der_integer_pair), and either exact `payload_bytes` or maximum
`integer_bytes` for the pair. All identifiers must be specified explicitly.

The checker exercises the previously implemented numerical domain bounds
(256-bit field, 255/256-bit order, cofactor 1..4), probable-prime, generator and
subgroup checks, substitution byte range, and exact sample OID/parameter
DER and public-key/signature payload shape. It reports possible octet-string
and integer-pair shapes without inferring which one an issuer intends.
These checks do not verify authority, security, certificate signatures,
private-key encoding or production-profile approval. The test profile is
synthetic and its illustrative OID association must never be used as a
production mapping.

## Outstanding authoritative data

The published OID names give identifiers, not the underlying numerical curve
or S-box definitions. We still need the authoritative tables and binding
rules for A/B/C/D and XchA/B/C, hash test/A, cipher test/A, and combined
signature test/A/B/C/D; the exact DER AlgorithmIdentifier, SPKI, PKCS#8,
signature and CMS encodings; and public issuer test specimens with expected
verification results. The 128-bit hash text describes 16-byte message
blocks, two 32-byte trailers and two trailer blocks. It requires clarification
of the actual serialized trailer sequence, checksum modulus and byte order.
The explicit-trailer adapter in the crypto forks accepts a caller-selected
32- or 64-byte byte sequence and does not assign a production interpretation.

Sources checked on 2026-12-21 include the locally retained standard text, the
[2026 research paper](https://al-fargoniy.uz/index.php/journal/article/view/1399)
and the [official E-IMZO documents page](https://e-imzo.soliq.uz/documents/).
None of these observations establishes a complete authoritative profile.
The supplied standards PDFs and CNG code are excluded.

## Published research interpretation of 128-bit framing

Orif Allanov's 2026 cryptanalysis of Ozmst 285:2024 algorithm 1 (pp. 259–260)
describes two trailer blocks, checksum reduction modulo the block width,
big-endian length encoding and initialization from the first block. This
supports studying a two-trailer 128-bit interpretation alongside the
literal 256-bit trailer widths in the standard text. The paper also reports
cryptanalytic concerns about the 128-bit mode.

The research-only helper emits a 32-byte trailer: 16-byte bit length followed
by 16-byte checksum. It counts the original message length, zero fills a
partial final block, and reduces the checksum modulo 2^128. The caller
explicitly chooses the checksum byte order for both block interpretation
and serialization; the reviewed research does not settle this detail.

    python -B contrib/ozmst-profile/framing128.py message.bin --checksum-byte-order big
    python -B contrib/ozmst-profile/test_framing128.py

The result can be supplied to existing explicitly framed crypto adapters.
The cases are independent serialization tests, not official known-answer
vectors. The helper selects no default production profile and makes no
claim of deployment security or authoritative OID binding.

Source: https://al-fargoniy.uz/index.php/journal/article/view/1399

## Public GOST reference comparison

RFC 4357 sections 11.1, 11.2 and 11.4 publish GOST reference parameters
under the original Russian OIDs. The numerical catalog contains six curve
identifiers (including exchange aliases), two digest S-boxes and five
cipher S-boxes. S-box nibbles are unpacked and transposed into K1..K8 row
order, and the curve cofactor is inferred from the Hasse interval and q.
Exact numerical matches can be compared against any explicitly supplied
candidate profile. An equal value does not establish an Ozmst OID binding.

    python -B contrib/ozmst-profile/reference_compare.py --profile candidate.json
    python -B contrib/ozmst-profile/reference_compare.py --sample sample.cer --kind certificate
    python -B contrib/ozmst-profile/test_reference_compare.py

The certificate shape check compares the RFC 4491 structural convention,
including an encapsulated 64-octet public key, two parameter OIDs, a raw
64-octet signature, and omitted signature parameters. It does not infer
coordinate or scalar byte order from lengths. The public RFC 4491 section
4.2 example certificate uses its original GOST OIDs and has a verified
self-signature with little-endian x||y, big-endian s||r and a little-endian
digest integer. The test fixture's TBSCertificate digest was computed
with the explicit RFC 4357 CryptoPro hash table using the independent
libsodium digest implementation. The Python arithmetic checks the fixture
and rejects two altered inputs. No certificate trust-chain validation or
national-profile assignment is implied.

Sources: https://www.rfc-editor.org/rfc/rfc4357 and
https://www.rfc-editor.org/rfc/rfc4491#section-4.2.

Independent native checks exercised all six original RFC curve identifiers
with the three private scalars 1, 2 and q-1 and six boundary digest values:
108 generated signatures verified and 108 zero-signature inputs rejected.
The same companion verified the public RFC 4491 signature after explicit
byte-order conversion, and the public Annex C test-table fixture exactly
matches RFC 4357 digest TestParamSet. These are scoped reference checks. The five RFC cipher tables each passed 16 direct-reference block comparisons and decryption round trips (80 each).

## Public specimen candidate search and legacy E-IMZO evidence

The public ImzoKit SDK's legacy mobile hash vectors identify the CryptoPro
digest table. Independently hashing its published eleven byte-input tests with
our native explicit-table implementation matched ten with RFC 4357 digest
OID 1.2.643.2.2.30.1; the test table 1.2.643.2.2.30.0 matched none. The
empty-message case differed: the current explicit-table implementation
absorbs an extra zero block, while the public SDK expects the conventional
two-trailer empty digest. This is a legacy compatibility observation; it
does not identify a production Ozmst 285:2024 parameter OID. Existing
explicit-table API behavior has been preserved.

Source: https://github.com/ulugbek-erkinov/imzokit/blob/8c9ede17ffa19aac0b3da774cab51ccef68a190a/spec/vectors/ozdst1106.json

For a public DER CSR or self-issued X.509 certificate, the candidate search
uses the supplied Ozmst-enabled libsodium library to hash the actual signed
DER using both RFC 4357 digest tables. It enumerates the four distinct
reference curves (retaining the aliases), raw or OCTET STRING key
encodings, coordinate order and byte order, raw or DER pair signature
encodings, scalar order and digest integer byte order. It accepts matches
only after curve/subgroup validation and signature verification.

    python -B contrib/ozmst-profile/candidate_pki_search.py --sample public.csr --kind csr --libsodium path/to/libsodium.dll
    python -B contrib/ozmst-profile/test_candidate_pki_search.py

The synthetic CSR has explicitly invented national OID associations for
testing and contains no real subject identity. Its digests were calculated
using the native explicit-table hash implementation. No private key,
subject attributes, public key values or signature bytes from an input
specimen are printed. A match is evidence about that specimen and the
finite reference catalog; no match may mean the specimen uses another
curve, table, encoding or algorithm. Certificate chain trust and national
production assignments are outside this search.

Public E-IMZO download and documentation pages and the government-issued
certificate registry law were reviewed. No publicly downloadable,
independently authenticated Ozmst 2024 DER specimen or numeric production
crosswalk was established by that search. Existing standards PDFs are
local and are excluded from the published test artifacts.

Reproduce the legacy vector comparison using the pinned public JSON linked
above (download it separately):

    python -B contrib/ozmst-profile/check_legacy_hash_vectors.py --vectors ozdst1106.json --libsodium path/to/libsodium.dll

The synthetic CSR and RFC 4491 public certificate each produced a single
verified candidate combination in a full-message native digest run:
CryptoPro-A/XchA alias pair, CryptoPro digest table, wrapped little-endian
x||y public key, raw big-endian s||r signature, little-endian digest integer.
Only the RFC sample has an independently published GOST encoding.

## Explicit legacy empty-message compatibility

The five crypto implementations expose an explicit two-trailer empty-input
choice. Existing explicit-table constructors/functions and test registrations
retain the extra zero message block for an empty input; all other input
lengths produce identical outputs under the two choices.

- GOST OpenSSL provider: supply uint `ozmst-empty-block=0` with the explicit
  digest initialization parameters, along with the caller's S-box.
- Bouncy Castle Java: `new OZMST285Algorithm2Digest(sBox, false)`.
- Bouncy Castle C#: `new OzMSt285Algorithm2Digest(sBox, false)`.
- Botan: `OZMST285_Alg2_Explicit(sbox, false)` (internal explicit prototype).
- libsodium: `crypto_hash_ozmst285_alg2_ex(..., 0)` or
  `crypto_hash_ozmst285_alg2_final_ex(..., 0)`; the original API retains mode 1.

The Java and C# choice is immutable per digest instance, copied when
creating a copy and retained by reset. Botan new-object and copy operations
preserve the mode. The EVP setting is copied with the context and may be
selected during explicit initialization. The libsodium streaming mode is
selected at finalization without changing the state structure.

The public legacy E-IMZO vector comparison can now be run with the
explicit native option:

    python -B contrib/ozmst-profile/check_legacy_hash_vectors.py --vectors ozdst1106.json --libsodium path/to/libsodium.dll --legacy-empty

The explicit CryptoPro table matches all eleven public legacy examples
with mode 0. Mode 1 retains its earlier empty digest and matches ten.
This interoperability choice does not bind the national 2024 hash OID;
the caller must continue to supply an explicit table.

Source: https://github.com/ulugbek-erkinov/imzokit/blob/8c9ede17ffa19aac0b3da774cab51ccef68a190a/spec/vectors/ozdst1106.json

Additional production research (2026-12-22): Presidential resolution PQ-293,
Appendix 2 topic 7, schedules research and implementation of asymmetric
parameter-generation algorithms through 2028. The 2026 Xayitov/Isakov paper
reports research curve construction under Ozmst 286 requirements. These
materials contain no official association of specific national production
curve OIDs with numerical parameters. The public legacy digest evidence
also does not establish the 2024 S-box assignments.

Sources: https://lex.uz/docs/-7067656 and
https://spaceknowladge.com/index.php/JOISR/article/download/6420/6653/12013

## TC26 reference expansion and cross-library interoperability

The extended catalog adds the 256-bit TC26 A curve from RFC 7836 Appendix
A.2 (cofactor four) and the original TC26 B/C/D OIDs from RFC 9215
Appendix C, whose numerical domains equal CryptoPro A/B/C respectively.
The base RFC 4357 catalog remains available separately. The public
specimen scanner now searches five distinct numerical domains under ten
original reference identifiers, preserving aliases. The profile comparator
reports TC26 numerical matches separately. No national Ozmst alias is
assigned. The 2024 national production bindings remain unverified.

The test-only `tc26-cases.vec` contains 36 cases across TC26 A–D with
three deliberately public scalar values and three digest boundary values.
`tc26-signatures.vec` contains 180 generated signatures from the five
independent OpenSSL, Botan, Java, C# and libsodium implementations. The
actual backends completed 900 verification operations and 3,600 invalid
scalar rejections. The standalone Python test independently verifies all
180 signatures and checks the case and participant inventory.

    python -B contrib/ozmst-profile/test_tc26_reference.py
    python -B contrib/ozmst-profile/test_tc26_signature_exchange.py

The public legacy digest corpus `legacy-hash-interop.vec` encodes the
eleven pinned ImzoKit inputs as exact bytes or a deterministic 100,000-byte
pattern. The five actual backends passed all eleven in both compatibility
modes (110 checks). Language-specific runners are included in their
respective crypto forks, with the shared native Python runner available
in every fork. The original-policy empty digest is intentionally
different; all nonempty outputs coincide.

    python -B contrib/ozmst-profile/test_legacy_hash_interop.py --libsodium path/to/libsodium.dll

The C/C++ and managed runners need the Ozmst-enabled provider or the
appropriate fork build. They take the shared vector file as their first
argument. The signature exchange uses public synthetic scalars and
previously verified scoped native/managed backend builds; this evidence
does not establish full upstream test-suite coverage or PKI trust.

Sources: https://www.rfc-editor.org/rfc/rfc7836#appendix-A.2
and https://www.rfc-editor.org/rfc/rfc9215#appendix-C.

## Synthetic PKI signature exchange

The public test corpus contains 180 complete objects produced from 36
synthetic TBS/content inputs with five real signature backends: 60
PKCS#10 CSRs, 80 X.509 certificates (issuer and leaf pairs), and 40
attached CMS SignedData objects with an external signer certificate.
This exercises issuer-key verification, CMS issuer-and-serial binding
and both raw and OCTET STRING public-key encapsulation. Every profile
contains an explicitly selected TC26 reference curve and CryptoPro
digest table. The national OIDs used in these fixtures are deliberately
test-only associations; they must not be used as production mappings.

The narrow explicit verifier checks exact algorithm identifiers,
signed DER/content, signer subgroup membership and signature arithmetic.
It supports direct attached CMS id-data with one signer, no signed
attributes, and a separately supplied signer certificate. It verifies
the certificate issuer name; certificate signatures are tested separately.
It does not perform certificate trust or policy validation.

All 180 synthetic objects verify independently with the native explicit
digest adapter. All extracted signatures were tested through the five
actual cryptographic backends (900 positive, 3600 boundary rejections).
The 36 exact signed-message digests matched all five backends under
both empty-message modes (360 comparisons). OpenSSL and Java/C# ASN.1
PKI parsers each completed 180 byte-for-byte structural DER round trips;
Botan's generic recursive DER decoder also completed 180. These scoped
backend comparisons used the retained verified builds. They do not
establish automatic native national PKI algorithm registration.

    python -B contrib/ozmst-profile/test_pki_exchange.py --libsodium path/to/libsodium.dll
    python -B contrib/ozmst-profile/test_legacy_hash_interop.py --libsodium path/to/libsodium.dll --vectors contrib/ozmst-profile/pki-hash.vec --count 36
    python -B contrib/ozmst-profile/prepare_pki_exchange.py export --output local-test-folder

The language-specific digest runners take pki-hash.vec and the expected
count 36. The language-specific DER runners consume the generated
pki-der.vec file. The prepare/assemble actions generate the test TBS
inputs and package public test signatures; pki-cases.vec and
pki-signatures.vec record the actual 36 cases and 180 signatures.
No certificate from a real person or an operational private key is
included. The published test scalars are deliberately synthetic.

Public structural specifications:
https://www.rfc-editor.org/rfc/rfc2986,
https://www.rfc-editor.org/rfc/rfc5280, and
https://www.rfc-editor.org/rfc/rfc5652.
Public searches of the national algorithm and parameter OIDs yielded
no authoritative 2024 national curve, S-box or PKI profile assignment.

## Extended CMS, key containers and constrained certificate paths

The explicit-profile CMS verifier supports attached or detached id-data
with one signer, direct signatures or DER signed attributes. It validates
contentType and messageDigest, optional signingTime syntax, attribute
uniqueness and canonical SET ordering, and signs/verifies the universal
SET tag encoding as required by RFC 5652. The caller supplies detached
content and the external signer certificate; missing or mismatched content
and signer identity are rejected.

The bounded leaf-first path checker verifies exact issuer names, validity
intervals, pinned self-signed root, CA BasicConstraints and path length,
KeyUsage keyCertSign if present, and each certificate signature. It requires
a single explicit profile and rejects unsupported critical extensions.
Revocation, full RFC 5280 name/policy constraints and application trust
stores remain outside this prototype.

The synthetic PrivateKeyInfo uses a caller-selected algorithm identifier
and a wrapped 32-byte little-endian scalar. This is an explicitly chosen
test encoding. PKCS8 encryption uses PBES2/PBKDF2-HMAC-SHA256 with AES-256-CBC
and PKCS7 padding. PFX v3 contains one encrypted shrouded private-key bag,
three public X.509 certificate bags, matching localKeyId and an RFC 7292
SHA-256 password integrity MAC. The MAC is verified before key decryption
and the decoded private scalar is checked against the leaf public key.
No operational private keys are included; the fixture password and
private scalars are deliberately public synthetic values.

The shared fixture contains 180 signed objects (60 certificates, 120 CMS
objects, 60 detached), 20 three-certificate chains, and 20 encrypted
PKCS8/PFX sets. All five backend signature implementations verified 900
extracted signatures and rejected 3600 invalid scalar inputs. The 52
exact content/DER hashes passed both modes in all five backends (520
comparisons). OpenSSL, Java/C#, and Botan reproduced 720 DER encodings.
OpenSSL standard PKCS8/PFX APIs, Java/C# parsers with standard crypto,
and the Botan and libsodium native AES adapters decrypted all 20 key
sets. The actual MAC and association checks were exercised.

    python -B contrib/ozmst-profile/test_extended_pki.py --digest path/to/libsodium.dll --aes path/to/libsodium.dll
    python -B contrib/ozmst-profile/prepare_extended_pki.py export --output local-test-folder

The Botan AES bridge is selected explicitly with --botan-bridge (and
--runtime-dir if a Windows runtime DLL directory is required). The
OpenSSL and BC key-container interop runners consume exported
key-containers.vec. The digest runners take extended-hash.vec and the
expected count 52; DER runners consume exported extended-der.vec.
The prepare/assemble actions reproduce synthetic container creation
with freshly generated salts and IVs. The published signatures and
test cases record actual scoped backend exchanges.

This is a constrained interoperability implementation with explicitly
selected test mappings. It does not register national private-key
encoding, certificate trust or production OID defaults. Multiple CMS
signers, embedded signer-certificate/CRL sets, arbitrary content types,
full certificate-path policy and actual hardware/application integration
are still separate work.

Sources: https://www.rfc-editor.org/rfc/rfc5652,
https://www.rfc-editor.org/rfc/rfc5208,
https://www.rfc-editor.org/rfc/rfc7292, and
https://www.rfc-editor.org/rfc/rfc5280.

## Multiple signers and revocation interoperability

The explicit-profile CMS verifier now accepts multiple issuer-and-serial
signers with embedded X.509 certificates and direct complete CRLs. All
signers must validate, roots must be provided independently, and CRL
issuer, validity, signature, key usage and revoked serials are checked.
The corpus contains 36 signature cases and 180 signatures from the five
existing backend implementations, assembled into 20 two-signer groups
with attached, detached and revoked variants.

    python -B contrib/ozmst-profile/test_multi_cms.py --digest path/to/libsodium.dll

This fixture checks valid attached/detached CMS, revoked signers, wrong
content, absent trust, duplicate signer IDs, corrupted CRLs and expired
CRLs. The Java PKIX test bridge uses the standard BC path validator on the
same public synthetic certificates and CRLs (40 accepted, 20 revoked).
The separate application operator test exercises CSR creation, enrollment
verification and tamper rejection (20 each). The OpenSC test fixture
exercises a synthetic PKCS#11 raw-signing session with explicit test key
and vendor mechanism, including size queries, retry and logout.

The bridge registrations are process-local, with synthetic numeric
profiles only. The portable verifier supports bounded direct chains and
direct complete CRLs; generalized CMS certificate choices, indirect/delta
CRLs and all path-policy combinations are outside its scope. Physical
token drivers and deployed CA/signing servers require separate validation.
National curve, S-box and PKI production assignments remain unverified.
Sources: https://www.rfc-editor.org/rfc/rfc5652 and
https://www.rfc-editor.org/rfc/rfc5280.

### Java application interoperability

With the OZmst-enabled BC core/provider classes and matching bcpkix and
bcutil libraries on the Java classpath, compile the three public test
runners in this directory. Run each in a separate JVM:

    java -cp <compiled-classes-and-BC-libraries> PkixExplicitInterop multi-cases.vec pkix.vec
    java -cp <compiled-classes-and-BC-libraries> ApplicationExplicitInterop multi-cases.vec pkix.vec
    java -cp <compiled-classes-and-BC-libraries> CmsExplicitInterop multi-cases.vec cms-operator.vec

The CMS runner exercises the real BC CMS operator API. It verifies 80
signers (20 attached and 20 detached two-signer envelopes), checks
embedded object counts and rejects 20 altered detached payloads. These
tests exercise the provider/operator interfaces; they use public
synthetic keys and do not configure or deploy EJBCA or SignServer.

## Additional certificate-path policies and CRL formats

The portable explicit-profile verifier processes complete version 1 and
version 2 CRLs, numbered direct complete/delta pairs, reason codes,
invalidity dates, and key identifiers. It validates both CRL signatures
and validity intervals, requires matching delta/base issuer and authority
key identifiers, rejects incompatible numbering, and processes
removeFromCRL for certificate holds. Unsupported scopes and indirect
CRLs fail closed in this portable verifier.

    python -B contrib/ozmst-profile/test_crl_formats.py --digest path/to/libsodium.dll --signer path/to/ozmst286.dll

The signed fixtures are generated with the published public synthetic
keys and four explicit TC26 candidate curves. They cover version 1
complete CRLs, delta revocation/removal, missing bases, mismatched
authority identifiers, zero CRL number, corrupted signatures, permanent
revocation and unsupported scopes.

The Java application adapter uses BC's standard PKIX validator for
explicit policy, policy mapping, anyPolicy inhibition, DNS name
constraints, delegated CRL issuers, indirect and delta CRLs, and target
constraints. The Java regression exercised 140 valid and 180 invalid
cases. All registrations and numeric curve mappings are synthetic.
The OpenSC dynamic fixture tests the vendor mechanism using a public
scalar, with key discovery, non-exportability checks, signature-size
queries, repeated initialization and independent EC verification.
A physical token and deployed CA/signing-server tests remain pending.

Recent research on O‘zMSt 286:2024 discusses candidate domain generation
and verifiability of international curves. These publications and the
Uzbek draft cryptographic-module requirements do not establish national
production OID assignments or production S-box tables.

References:
- https://www.rfc-editor.org/rfc/rfc5280
- https://spaceknowladge.com/index.php/JOISR/article/view/6421
- https://spaceknowladge.com/index.php/JOISR/article/view/6420
- https://project.tris.uz/doc-list/226

In the Java test classpath from the previous section, compile
PkixPolicyValidator.java and PolicyExplicitInterop.java alongside
PkixExplicitInterop.java. Run the policy suite in a fresh JVM:

    java -cp <compiled-classes-and-BC-libraries> PolicyExplicitInterop multi-cases.vec pkix.vec

PkixPolicyValidator accepts an explicit trust set, leaf-first path,
validation time, initial policy set, revocation options, certificates/CRLs
and optional target selector. The calling application supplies a
configured BC provider; synthetic OID registration is limited to tests.

For native cross-library PKIX tests, the numbered complete CA CRL now
includes signed Freshest CRL distribution information, allowing OpenSSL
to select the supplied delta CRL. The Java exporter still validates the
full corpus before completion; no network retrieval is needed.

## Stock EJBCA deployed enrollment probe

Run the local integration probe with PowerShell 7.4 or newer, Docker and
a Java JDK with keytool:

    pwsh -File contrib/ozmst-profile/test-stock-deployment.ps1

The probe starts the official pinned EJBCA Community image in a disposable
container with its network disabled and waits for ManagementCA. It issues
an RSA end-entity certificate through the actual EJBCA CLI and compares the
issued public key with the original CSR. It then submits a public synthetic
OZmSt CSR from the existing fixture manifest. The stock application is expected
to reject the request at the BC key factory for OID 1.2.860.3.15.2.1.2.1.
The probe requires that no certificate is issued for the rejected request.
Its local synthetic credentials and temporary key store are generated at
runtime and removed after the probe. The container has no published ports.

This establishes a deployed baseline and identifies the provider registration
dependency for OZmSt enrollment. An opt-in provider configured with explicit
parameters and a real positive OZmSt enrollment remain necessary.

Reference: https://docs.keyfactor.com/how-to/latest/quick-start-ejbca-container-with-unauthenticated-n

## Explicit-profile certificate enrollment

The actual CertificateProfile verification path now recognizes the
OZmSt algorithm 2 key OID 1.2.860.3.15.2.1.2.1, provided the selected
certificate profile explicitly authorizes it. The curve OID must also
be explicitly listed in the profile's available elliptic curves. The
encoded key is independently decoded by the configured BC KeyFactory
so unknown curve/hash combinations and invalid public keys are rejected.
The existing ECC encryption-usage restriction applies to OZmSt keys.

Use the BC Java fork's local test bundle and explicit synthetic
configuration. Compile the modified CertificateProfile and X509CAImpl
against the deployed Java 21 EJBCA EAR libraries. For an isolated
container test, patch cesecore-common.jar and cesecore-x509ca.jar with
the resulting classes. The SignServer fork's patch-application-jars.py
utility can assemble the local patched JARs. Mount the BC JARs in both
the WildFly module path and application EAR and CLI library paths.
Set JAVA_TOOL_OPTIONS to the explicit profile file before startup.

ProfileFixture.java creates a certificate-profile XML from a public
synthetic CSR and verifies rejection of missing algorithm approval
and a mismatched curve. EndEntityFixture.java creates the paired
end-entity profile from the selected CA ID.

    java ProfileFixture synthetic-enrollment.csr certprofile_OzmstExplicit-7701.xml
    java EndEntityFixture MANAGEMENT_CA_ID entityprofile_OzmstExplicitEntity-7702.xml

Run the helpers with the local patched EJBCA and BC libraries on the
classpath and the explicit provider property set. Import the XML
profiles into the isolated deployment with ca importprofiles, selecting
ManagementCA. Enroll a user with certprofile OzmstExplicit and eeprofile
OzmstExplicitEntity, then call createcert with the OZmSt CSR. Existing
default certificate profiles retain their original allowed algorithms.

The deployed test generated an OZmSt key and CSR inside SignServer,
issued its certificate in EJBCA using the configured certificate and
end-entity profiles, and transferred the issued certificate chain back
to the SignServer token. The CSR, issued public key, CA signature and
certificate path were independently checked. A separate attempt using
the default ENDUSER certificate profile was rejected. The issuing test
CA used its existing standard ECDSA signing key. Creation and operation
of an OZmSt-signed CA remain separate additional integration work.

## OZmSt root CA signing and revocation

The CA token and certificate issuance code accept a numeric OZmSt
algorithm 2 signature OID only when the configured BC provider exposes
the corresponding explicit signature service and the PKI identifier
finder returns that OID with absent parameters. Key import requires
the explicitly configured signature OID as the key specification and
verifies that the private and public keys match before storing them.
The normal RSA encryption/test key can remain a separate token alias.
The CA certificate profile still controls the key algorithm and exact
curve OID.

Use the pinned isolated EJBCA image and the local BC deployment bundle
described above. Compile OzmstSignaturePolicy, CABaseCommon and
X509CAImpl into ca-patches/server against the existing certificate-profile
patch and deployed server libraries. Compile CaInitCommand and
CryptoTokenImportKeyPairCommand into ca-patches/cli against those
classes and the actual CLI libraries. Extract the CLI distribution
into app-stock/ejbca-cli-compile and run the local patch builder:

    python -B patch-ca-jars.py BUNDLE_DIRECTORY

Mount the resulting cesecore-common.jar and cesecore-x509ca.jar in
the EAR library paths and cesecore-common.jar and ejbca-ejb-cli.jar
in the CLI library paths. The prior profile authorization changes
are included through the app-patches JARs. Keep the replacement BC
JARs and the explicit profile JVM property in both classpaths.

RootCaFixture.java generates a disposable root key pair, an independent
leaf CSR and the two certificate-profile XML files using the configured
synthetic profile. Import the root certificate profile before creation.
With the fixture files placed in the isolated container, use a software
crypto token and a separate RSA default key:

    ejbca.sh cryptotoken create --token OzmstRootToken --pin <test-pin> --autoactivate true --type SoftCryptoToken
    ejbca.sh cryptotoken generatekey --token OzmstRootToken --alias defaultKey --keyspec 2048
    ejbca.sh cryptotoken importkeypair --token OzmstRootToken --alias ozmstSign --privkey-file /tmp/fixture/root-signing-private.pem --pubkey-file /tmp/fixture/root-signing-public.pem --key-algorithm 1.2.860.3.15.2.1.2.1 --key-spec 1.2.860.3.15.2.1.2.2.2.2 --auth-code <test-pin> --privkey-pass <test-pin>
    ejbca.sh ca init --caname OzmstRootCA --dn CN=OzmstRootCA --tokenName OzmstRootToken --tokenPass <test-pin> --tokenprop /tmp/fixture/ca-token.properties -v 3 --policy null -s 1.2.860.3.15.2.1.2.2.2.2 -certprofile OzmstRoot

The token properties name ozmstSign for certSignKey and crlSignKey
and defaultKey for defaultKey, keyEncryptKey and testKey. The initial
CRL is published when the CA is initialized. Import the leaf profile
and use EndEntityFixture with the new CA ID and certificate profile ID
7712. Enroll and issue the first leaf using createcert. Download the root,
leaf and initial complete CRL. Revoke the leaf, run ca createcrl and
download the new complete CRL. To test the delta path, set
deltaCRLPeriod to 3600000, save the newest complete base CRL, create a
new independent CSR with RootCaFixture's delta-leaf mode, issue and
revoke it, then run ca createcrl -delta and ca getcrl -delta.

VerifyRootCaDeployment.java checks the root, issued leaf and CSR,
the complete CRL signatures, and the accepted and revoked PKIX
paths. When the delta files are present it also verifies the
complete-plus-delta path. Pass the directory containing the public
outputs, named ozmst-root-ca.pem, ozmst-root-leaf.pem,
root-leaf-request.csr, ozmst-initial.crl, ozmst-revoked.crl and, for the
delta checks, ozmst-delta-base.crl, ozmst-delta.crl,
ozmst-delta-leaf.pem and delta-leaf-request.csr.

    python -B verify_root_ca_native.py RESULT_DIRECTORY EXPLICIT_DIGEST_DLL

The native verifier checks the public CSR and certificate signatures,
the complete and delta CRL signatures, the revoked serials and reason,
and tamper rejection, using the independent digest and EC arithmetic.
The deployed CA created its self-signed OZmSt root, issued two OZmSt
leaves and signed complete CRLs 1 through 3 and delta CRL 4. The default
key stayed separate. The CLI rejected an unregistered signature OID
and an imported key pair whose public and private keys differed.
These are explicit synthetic deployment tests using an imported CA key.

### Native software-token signing keys

The soft-token CA initialization path can generate the algorithm 2 signing
key inside the server. Install the explicit synthetic provider configuration
above and import the OzmstRoot profile into a disposable instance. Use a
fresh test-only token PIN. The CLI can log its arguments, so keep test
logs private.

    ejbca.sh ca init --caname OzmstRootCA --dn CN=OzmstRootCA --tokenName OzmstNativeToken --tokenType soft --tokenPass <test-pin> -v 3 --policy null -s 1.2.860.3.15.2.1.2.2.2.2 --keyspec 1.2.860.3.15.2.1.2.1.1 -certprofile OzmstRoot
    ejbca.sh ca getcacert --caname OzmstRootCA -f /tmp/native-root.pem

After a full server restart with the same database, wait for the application
to finish deployment. Generate a new CRL and check its signature against
the saved public root. The isolated deployment verified the self-signature
and CRL number 2 under the same public key after restart.

    ejbca.sh ca createcrl --caname OzmstRootCA
    ejbca.sh ca getcrl --caname OzmstRootCA -f /tmp/after.crl

For a separate signing alias, the software token accepts an explicit
OZMST2:<curve OID>:<signature OID> specification. The standalone CLI
uses the SIGN template by default.

    ejbca.sh cryptotoken generatekey --token OzmstNativeToken --alias rotationTest --keyspec OZMST2:1.2.860.3.15.2.1.2.1.1:1.2.860.3.15.2.1.2.2.2.2

On a fresh deployment, replacing the last curve arc with 99 or the last
signature arc with 99 failed before the valid command succeeded under
the same alias. Repeating the valid command failed because the alias
already existed. An unused alias with --key-usage ENCRYPT also failed.
The CA could still issue CRL 2. Generating an additional alias does
not switch the active CA key. These tests use synthetic parameters
and cover software tokens only.

### Software CA signing-key rotation

On a disposable synthetic CA from the preceding example, save the original
public certificate before renewal. Use a disposable PIN containing separators
for this test. The CLI tries password decryption on tokenPass and can report
a decryption error for a plaintext hexadecimal value of length 32.

    ejbca.sh ca renewca --caname OzmstRootCA -R
    ejbca.sh ca getcacert --caname OzmstRootCA -f /tmp/renewed.pem
    ejbca.sh ca createcrl --caname OzmstRootCA
    ejbca.sh ca getcrl --caname OzmstRootCA -f /tmp/rotated.crl

Copy just the public roots and DER CRL to the verification directory.
Use the configured fork provider and its dependencies on the class path.

    java -Dorg.bouncycastle.ozmst.algorithm2.config=synthetic-profiles.properties -cp "<provider-classpath>" VerifySoftRotation.java native-root.pem renewed.pem rotated.crl

The test verifies each root self-signature, different public keys and
serials, unchanged subject, key parameters and signature OID, and CRL
verification with the new key only. The isolated deployment produced
CRL 3 after rotation. The synthetic test covers an in-place self-signed
software CA renewal. External CA rollover and hardware tokens require
separate verification.

### Post-restart enrollment after rotation

Restart the isolated server after copying the two public roots and before
generating the next complete CRL. Wait for the CA to appear in ca listcas.
Use the OzmstRootLeaf and OzmstRootEntity profiles for this CA and a fresh
test user with a user-generated key. Enroll the synthetic CSR using
createcert. Supply two additional arguments to the rotation verifier,
the issued certificate and the original PEM CSR.

    java -Dorg.bouncycastle.ozmst.algorithm2.config=synthetic-profiles.properties -cp "<provider-classpath>" VerifySoftRotation.java native-root.pem renewed.pem rotated.crl new-leaf.pem root-leaf-request.csr

The isolated deployment signed CRL 3 and issued the leaf after restart.
The verifier checked the CSR signature and public-key binding, rejected
the former CA key for the leaf and CRL, and validated the leaf against the
renewed trust anchor with CRL checking enabled. Passing the other synthetic
CSR (delta-leaf-request.csr) failed the enrollment check. The three-file
mode remains available for deployments testing just root and CRL rotation.

### Complete CRLs across a signing-key change

Use two independently trusted synthetic roots with the same subject.
Save the original root as old.pem and its initial complete CRL as
initial.crl. Issue PreviousLeaf.pem under the original key using the
root-leaf-request CSR. Run ca renewca --caname OzmstRootCA -R, save
new.pem and issue CurrentLeaf.pem using the delta-leaf-request CSR.
Generate a complete CRL with ca createcrl and save it as before.crl.
Run ra revokeendentity --username PreviousLeaf -r 1, create a fresh
complete CRL and save it as after.crl. Use PEM certificates and DER CRLs.

    java -Dorg.bouncycastle.ozmst.algorithm2.config=synthetic-profiles.properties -cp "<provider-classpath>" VerifyRotationRevocation.java RESULTS_DIRECTORY

The verifier uses the SUN PKIX validator with BC signature services in
an isolated runtime. Only the selected complete CRL is supplied for
each validation. With the previous root alone the new CRL signer could
not be authenticated. With both roots provisioned, the old leaf passed
before revocation and subsequently failed specifically for key compromise.
The current leaf passed both checks. CRL numbers were 1, 3 and 4.

The BC PKIX validator reported "Cannot verify CRL" on the old leaf with
the new complete CRL before revocation, even with both anchors present.
That provider-specific case remains open. This test assumes explicit
trust in both public roots and does not establish trust in a new root
from its subject name.

### BC PKIX with a rollover link certificate

For the BC path test, save the public link certificate from the same
renewal (CA administration, link certificate export, or the deployment
API CAAdminSessionRemote.getLatestLinkCertificate(caId)) as link.der
in the results directory. The certificate carries the new signing key
and is signed by the original CA. Keep the old and new self-signed
certificates in their separate files. Use an isolated test instance and
run the preceding verification with the additional flag:

    java -Dorg.bouncycastle.ozmst.algorithm2.config=synthetic-profiles.properties -cp "<provider-classpath>" VerifyRotationRevocation.java RESULTS_DIRECTORY --linked

The BC PKIX check trusts only the original root for the previous leaf.
It supplies the replacement self-signed certificate as a store candidate.
Without the link, CRL 3 failed signature validation for this path.
With the link, the same leaf passed with CRL 3 and failed with REVOKED
at index 0 for CRL 4. The verifier independently checks the key compromise
entry, the link signature and its binding to the replacement key.
The SUN checks still run using their original dual-anchor configuration.
Use fresh results within certificate and CRL validity windows.

For an additional same-name negative control supply a second, independently
generated synthetic CA directory after --linked. It must contain new.pem,
CurrentLeaf.pem and before.crl from a different key rotation with the same
issuer DN and overlapping CRL validity. The test uses the primary after.crl
thisUpdate as the historical evaluation time. It verifies the unrelated CA
and leaf under their own anchor, then requires BC PKIX to reject the foreign
CRL under the original anchor even with the genuine link present.

    java -Dorg.bouncycastle.ozmst.algorithm2.config=synthetic-profiles.properties -cp "<provider-classpath>" VerifyRotationRevocation.java RESULTS_DIRECTORY --linked UNRELATED_DIRECTORY

## Offline issuer and rollover checks

Run from this directory using the synthetic provider bundle with the BC Java
fork's main provider classes from 74c8906 (CertPathValidatorUtilities,
ReasonsMask and RFC3280CertPathUtilities). Use a separate output directory
and put that directory first in RUN_CP followed by the provider classpath.

    javac -cp PROVIDER_CP -d OUTPUT NamedInterop.java PkixExplicitInterop.java PkixPolicyValidator.java
    java -cp RUN_CP NamedInterop multi-cases.vec issuer-controls.vec --issuer-controls
    java -cp RUN_CP NamedInterop multi-cases.vec named-lists.vec

The runner pins one anchor and checks the supporting signers at a fixed
historical time. The 240 issuer checks distinguish malformed lists from
revocation and valid paths. The 820 rollover checks exercise named direct
and delegated lists. Both use offline evidence through PkixPolicyValidator.
These commands exercise the profile adapter. They do not deploy a server
or enable an online distribution point.

## Live CRL Store distribution

Use a fresh isolated EJBCA container with the explicit synthetic root
described above. Keep the initial complete list (1), generate a second
complete list (2), then generate delta 3 against base 2. Export with
ca getcacert and ca getcrl (including -delta for the last list).
Place the public exports root.pem, initial.crl, complete.crl and delta.crl
in a separate evidence directory. The provider directory contains
bcprov.jar, bcutil.jar, bcpkix.jar and synthetic-profiles.properties.

    ./test-crlstore.ps1 -Container TEST_CONTAINER -PublicDir EVIDENCE -ProviderDir PROVIDER

Use PowerShell 7.4+ and JDK 21. The verifier checks signatures, issuer,
numbers and the critical delta indicator before comparing DER exports
with HTTP results. The issuer index is ordinary Base64 percent-encoded
for the servlet. The current complete and delta queries and numbered
queries must match byte for byte. Missing number 99 must give an empty
204 response. The test uses a self-signed TLS endpoint on container
loopback with Docker network mode none. It tests distribution, while
VerifyRootCaDeployment checks leaf status and revocation reasons.

### Checking leaf status from servlet responses

For a fresh synthetic root retain list 1. Enable delta issuance, issue
both test leaves, revoke the first for key compromise and generate full
list 2. Revoke the second for key compromise and generate delta 3. Add
root-leaf.pem, delta-leaf.pem and root-leaf-request.csr to the four public
exports above. Run while the fixture certificates and latest lists are valid.

    ./test-crlstore.ps1 -Container TEST_CONTAINER -PublicDir EVIDENCE -ProviderDir PROVIDER -CheckRevocation

The additional check uses the DER response bodies fetched over HTTP.
It validates the first path with list 1, requires revocation with list 2
and verifies the first revocation persists with the delta. The second
path must validate with list 2 alone and fail for revocation with lists
2 and 3 combined. Both entries must state key compromise. The two
certificates must have distinct serials and the same issuer. The PKIX
decisions run locally with the explicit provider after retrieval.

### Signing key replacement in an isolated CA

Use a full fork checkout including the EJBCA CLI CA package, PowerShell
7.4+, Java 21 and the pinned local CE image used by test-stock-deployment.ps1.
The provider directory contains the three synthetic BC jars and
synthetic-profiles.properties. Supply the application patches described
above (cesecore-common.jar, cesecore-x509ca.jar, ejbca-ejb-cli.jar) and
the extracted EAR and CLI library directories. The script compiles the
two CLI classes from the checkout into a temporary copy of the CLI jar.

    ./test-ca-binding.ps1 -ProviderDir PROVIDER -PatchedDir PATCHES -EarLib EAR_LIB -CliLib CLI_LIB

The test creates a fresh network-disabled container and two disposable
software tokens. Both tokens have an ozmstSign alias with the same explicit
profile and different public points. The CA certificate stays fixed.
The initial token must issue a valid leaf. Moving the CA reference to the
second token must reject issuance and CRL creation. The CRL command must
signal failure to the caller even when the server logs the exception.
The downloaded list must remain byte-identical. Restoring the original
token must issue the previously rejected CSR under a fresh test enrollment
and create list 2. The offline verifier checks both requests, leaf keys,
issuers, signature OIDs, signature validity and the list sequence 1, 1, 2.
The fixture keys are local and ephemeral. This is software-token evidence.

The same deployment also tests delta publication. After complete list 2
it revokes the first leaf for key compromise and generates delta 3.
A second revocation is pending when the CA switches tokens. The delta
command must report a signature failure with a nonzero status. The latest
delta must remain byte-identical to list 3. After restoring the CA token,
delta 4 must contain both revocations and the complete list must remain
byte-identical to list 2. The verifier checks both signer keys, the
critical base indicator, the two distinct serials and both reason codes.
The script compares the deployed CLI exports with both the latest and
numbered CRL Store HTTP responses before, during and after each mismatch.
List 2 must be absent during the complete-list rejection and list 4 during
the delta rejection. Each missing-number request must return HTTP 204
with an empty body. Each successful HTTP response must match its signed
CLI export by SHA-256. There are 16 positive responses and two absence
checks, with no retry of individual decisions. Requests stay on the
isolated container loopback. SHA-1 is used only for the servlet issuer
lookup index. The verifier authenticates the lists with the CA key.
