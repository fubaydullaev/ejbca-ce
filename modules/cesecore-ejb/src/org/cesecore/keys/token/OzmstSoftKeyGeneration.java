package org.cesecore.keys.token;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;

import com.keyfactor.util.certificate.SimpleCertGenerator;
import com.keyfactor.util.keys.token.CryptoToken;
import com.keyfactor.util.keys.token.CryptoTokenOfflineException;
import com.keyfactor.util.keys.token.KeyGenParams;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.operator.OperatorCreationException;
import org.cesecore.certificates.ca.OzmstSignaturePolicy;
import org.cesecore.certificates.certificateprofile.CertificateProfile;

/** Generates an explicitly configured OZmSt signing key inside an active software token. */
final class OzmstSoftKeyGeneration {
    private static final ASN1ObjectIdentifier KEY_OID = new ASN1ObjectIdentifier(CertificateProfile.OZMST_ALGORITHM2_KEY_OID);

    private OzmstSoftKeyGeneration() {
    }

    static boolean isRequested(final String specification) {
        return specification.startsWith(OzmstSignaturePolicy.KEY_GENERATION_PREFIX);
    }

    static void generate(final CryptoToken token, final KeyGenParams parameters, final String alias)
            throws InvalidAlgorithmParameterException, InvalidKeyException, CryptoTokenOfflineException {
        final String[] identifiers = parameters.getKeySpecification()
                .substring(OzmstSignaturePolicy.KEY_GENERATION_PREFIX.length()).split(":", -1);
        if (identifiers.length != 2 || !OzmstSignaturePolicy.isConfigured(identifiers[1])) {
            throw new InvalidAlgorithmParameterException("Expected OZMST2:<curve OID>:<configured signature OID>");
        }
        final ASN1ObjectIdentifier curveOid;
        try {
            curveOid = new ASN1ObjectIdentifier(identifiers[0]);
        } catch (IllegalArgumentException e) {
            throw new InvalidAlgorithmParameterException("Invalid OZmSt curve OID", e);
        }
        if (!curveOid.on(KEY_OID)) {
            throw new InvalidAlgorithmParameterException("Expected an OZmSt algorithm 2 curve OID");
        }
        // The CA sends no template. The standalone CLI supplies SIGN by default.
        final KeyGenParams signing = KeyGenParams.builder(parameters.getKeySpecification())
                .withKeyPairTemplate(KeyGenParams.KeyPairTemplate.SIGN).build();
        final boolean defaultAttributes = parameters.getPublicAttributesMap().isEmpty() && parameters.getPrivateAttributesMap().isEmpty();
        final boolean signingAttributes = signing.getPublicAttributesMap().equals(parameters.getPublicAttributesMap())
                && signing.getPrivateAttributesMap().equals(parameters.getPrivateAttributesMap());
        if (!token.isInstanceOf(SoftCryptoToken.class) || !(defaultAttributes || signingAttributes)) {
            throw new InvalidAlgorithmParameterException("OZmSt key generation requires a software token and default or SIGN attributes");
        }

        final SoftCryptoToken softToken = token.getConcreteToken(SoftCryptoToken.class);
        final String provider = softToken.getSignProviderName();
        final KeyPair pair;
        final X509Certificate holder;
        try {
            final KeyPairGenerator generator = KeyPairGenerator.getInstance(KEY_OID.getId(), provider);
            generator.initialize(new ECGenParameterSpec(curveOid.getId()));
            pair = generator.generateKeyPair();
            holder = SimpleCertGenerator.forTESTCaCert()
                    .setSubjectDn("CN=SignatureKeyHolder")
                    .setIssuerDn("CN=SignatureKeyHolder")
                    .setValidityDays(36500)
                    .setIssuerPrivKey(pair.getPrivate())
                    .setEntityPubKey(pair.getPublic())
                    .setSignatureAlgorithm(identifiers[1])
                    .setLdapOrder(true)
                    .generateCertificate();
            holder.verify(pair.getPublic(), provider);
        } catch (InvalidAlgorithmParameterException e) {
            throw e;
        } catch (GeneralSecurityException | IOException | OperatorCreationException e) {
            throw new InvalidKeyException("Cannot generate or verify the OZmSt signing key", e);
        }

        synchronized (softToken) {
            if (softToken.getTokenStatus() != CryptoToken.STATUS_ACTIVE) {
                throw new CryptoTokenOfflineException("The OZmSt software token is not active");
            }
            if (softToken.isAliasUsed(alias)) {
                throw new InvalidKeyException("alias " + alias + " is in use");
            }
            final byte[] previousData = softToken.getTokenData();
            try {
                softToken.storeKey(alias, pair.getPrivate(), new Certificate[] { holder }, null);
                final PublicKey storedPublicKey = softToken.getPublicKey(alias);
                if (storedPublicKey == null || !Arrays.equals(storedPublicKey.getEncoded(), pair.getPublic().getEncoded())
                        || softToken.getPrivateKey(alias) == null || previousData == softToken.getTokenData()) {
                    throw new InvalidKeyException("Cannot read or serialize the generated OZmSt signing key");
                }
            } catch (GeneralSecurityException | CryptoTokenOfflineException e) {
                try {
                    softToken.deleteEntry(alias);
                } catch (GeneralSecurityException | IOException | CryptoTokenOfflineException cleanup) {
                    e.addSuppressed(cleanup);
                }
                if (e instanceof CryptoTokenOfflineException) {
                    throw (CryptoTokenOfflineException) e;
                }
                throw new InvalidKeyException("Cannot store the generated OZmSt signing key", e);
            }
        }
    }
}
