/* SPDX-License-Identifier: LGPL-2.1-or-later */
package org.ozmst.review;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Signature;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.crypto.params.OZMST286Algorithm1Parameters;
import org.bouncycastle.crypto.params.OZMST286Algorithm1PrivateKeyParameters;
import org.bouncycastle.crypto.signers.OZMST286Algorithm1MessageSigner.Encoding;
import org.bouncycastle.jcajce.provider.asymmetric.ozmst.BCOZMST286Algorithm1PrivateKey;
import org.bouncycastle.jcajce.provider.asymmetric.ozmst.BCOZMST286Algorithm1PublicKey;
import org.bouncycastle.jcajce.spec.OZMST286Algorithm1SignatureSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.encoders.Hex;
import org.junit.BeforeClass;
import org.junit.Test;
import static org.junit.Assert.*;

/** Tests prerequisite boundaries only; no EJBCA/SignServer deployment or production PKI claim. */
public class OzmstPkiReadinessTest {
    private static final String RAW = "NONEwithOZMST286-ALG1-BE-MINIMAL";
    private static final String MESSAGE = "OZMST285-ALG2-EXPLICITwithOZMST286-ALG1-BE-MINIMAL";
    private static final Provider PROVIDER = new BouncyCastleProvider();
    private static BCOZMST286Algorithm1PrivateKey privateKey;
    private static BCOZMST286Algorithm1PublicKey publicKey;
    private static OZMST286Algorithm1SignatureSpec profile;
    private static byte[] digest, expected;

    private static BigInteger integer(String value) { return new BigInteger(value, 16); }

    @BeforeClass
    public static void loadIndependentFixture() throws Exception {
        String file = System.getProperty("ozmst.fixture");
        assertNotNull("Supply -Dozmst.fixture=the-40-record-oracle", file);
        OZMST286Algorithm1Parameters domain = null;
        byte[] table = null;
        String[] first = null;
        int records = 0;
        try (BufferedReader input = new BufferedReader(new InputStreamReader(new FileInputStream(file), "US-ASCII"))) {
            String line;
            while ((line = input.readLine()) != null) {
                if (line.startsWith("# Explicit S-box: ")) {
                    assertNull(table);
                    table = Hex.decode(line.substring(18));
                } else if (!line.startsWith("#")) {
                    String[] fields = line.split("\\|", -1);
                    if ("D".equals(fields[0])) {
                        assertNull(domain);
                        assertEquals(5, fields.length);
                        domain = new OZMST286Algorithm1Parameters(integer(fields[1]), integer(fields[2]),
                                integer(fields[3]), integer(fields[4]));
                    } else {
                        assertEquals("V", fields[0]);
                        assertEquals(11, fields.length);
                        if (first == null) first = fields;
                        ++records;
                    }
                }
            }
        }
        assertEquals(40, records);
        assertNotNull(domain);
        assertNotNull(first);
        assertEquals(128, table.length);
        assertEquals("-", first[5]);
        OZMST286Algorithm1PrivateKeyParameters key = new OZMST286Algorithm1PrivateKeyParameters(
                integer(first[2]), integer(first[3]), domain);
        privateKey = new BCOZMST286Algorithm1PrivateKey(key);
        publicKey = new BCOZMST286Algorithm1PublicKey(key.getPublicKey());
        profile = new OZMST286Algorithm1SignatureSpec(table, Encoding.BE_MINIMAL, null);
        digest = BigIntegers.asUnsignedByteArray(32, integer(first[1]));
        int p = (domain.getP().bitLength() + 7) / 8;
        int q = (domain.getQ().bitLength() + 7) / 8;
        expected = new byte[p + q];
        System.arraycopy(BigIntegers.asUnsignedByteArray(p, integer(first[8])), 0, expected, 0, p);
        System.arraycopy(BigIntegers.asUnsignedByteArray(q, integer(first[9])), 0, expected, p, q);
    }

    @Test
    public void explicitPrimitiveProfileWorks() throws Exception {
        Signature raw = Signature.getInstance(RAW, PROVIDER);
        raw.setParameter(profile);
        raw.initSign(privateKey);
        raw.update(digest);
        assertArrayEquals(expected, raw.sign());
        raw.initVerify(publicKey);
        raw.update(digest);
        assertTrue(raw.verify(expected));
        Signature message = Signature.getInstance(MESSAGE, PROVIDER);
        message.setParameter(profile);
        message.initSign(privateKey);
        byte[] input = {1, 2, 3};
        message.update(input);
        byte[] value = message.sign();
        message.initVerify(publicKey);
        message.update(input);
        assertTrue(message.verify(value));
    }

    @Test
    public void explicitNamesDoNotPretendToHaveOperatorOids() throws Exception {
        for (String name : new String[]{RAW, MESSAGE}) {
            try {
                new DefaultSignatureAlgorithmIdentifierFinder().find(name);
                fail("Prototype must not invent an ASN.1 signature identifier");
            } catch (IllegalArgumentException expected) {
                assertNotNull(expected.getMessage());
            }
            try {
                new JcaContentSignerBuilder(name).setProvider(PROVIDER).build(privateKey);
                fail("No ContentSigner profile has been assigned");
            } catch (IllegalArgumentException expected) {
                assertNotNull(expected.getMessage());
            }
        }
    }

    @Test
    public void explicitKeysDoNotPretendToBeSpkiOrPkcs8() throws Exception {
        assertNull(publicKey.getFormat());
        assertNull(publicKey.getEncoded());
        assertNull(privateKey.getFormat());
        assertNull(privateKey.getEncoded());
        try {
            KeyFactory.getInstance(publicKey.getAlgorithm(), PROVIDER);
            fail("No encoded key factory has been assigned");
        } catch (NoSuchAlgorithmException expected) {
            assertNotNull(expected.getMessage());
        }
        try {
            // The constructor defers validation; force the request-info encoding path.
            // Ed25519 is only the control ContentSigner, never an Ozmst OID assignment.
            KeyPair control = KeyPairGenerator.getInstance("Ed25519", PROVIDER).generateKeyPair();
            new JcaPKCS10CertificationRequestBuilder(new X500Name("CN=Explicit prototype"), publicKey)
                    .build(new JcaContentSignerBuilder("Ed25519").setProvider(PROVIDER)
                            .build(control.getPrivate()));
            fail("No encoded public key profile has been assigned");
        } catch (IllegalArgumentException expected) {
            // Different BC versions reject at different ASN.1 layers.
        } catch (NullPointerException expected) {
            // A null encoding cannot form SubjectPublicKeyInfo.
        }
    }

    @Test
    public void existingEd25519Pkcs10RoundTripStillWorks() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519", PROVIDER).generateKeyPair();
        PKCS10CertificationRequest request = new JcaPKCS10CertificationRequestBuilder(
                new X500Name("CN=Readiness control"), pair.getPublic()).build(
                new JcaContentSignerBuilder("Ed25519").setProvider(PROVIDER).build(pair.getPrivate()));
        JcaPKCS10CertificationRequest decoded = new JcaPKCS10CertificationRequest(request.getEncoded());
        decoded.setProvider(PROVIDER);
        assertArrayEquals(pair.getPublic().getEncoded(), decoded.getPublicKey().getEncoded());
        assertTrue(decoded.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider(PROVIDER)
                .build(decoded.getPublicKey())));
        byte[] changed = request.getEncoded();
        changed[changed.length - 1] ^= 1;
        assertFalse(new PKCS10CertificationRequest(changed).isSignatureValid(
                new JcaContentVerifierProviderBuilder().setProvider(PROVIDER).build(pair.getPublic())));
    }
}
