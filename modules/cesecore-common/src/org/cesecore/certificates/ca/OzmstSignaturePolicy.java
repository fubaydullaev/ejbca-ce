package org.cesecore.certificates.ca;

import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Signature;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder;

/** Recognizes only explicitly registered OZmSt signing profiles. */
public final class OzmstSignaturePolicy {
    private static final ASN1ObjectIdentifier SIGNATURE_ROOT =
            new ASN1ObjectIdentifier("1.2.860.3.15.2.1.2.2.2");

    public static final String KEY_GENERATION_PREFIX = "OZMST2:";

    public static String softwareKeySpecification(final String keySpecification, final String signatureAlgorithm) {
        return isConfigured(signatureAlgorithm)
                ? KEY_GENERATION_PREFIX + keySpecification + ":" + signatureAlgorithm : keySpecification;
    }

    private OzmstSignaturePolicy() {
    }

    public static boolean isConfigured(final String algorithm) {
        if (algorithm == null || !algorithm.startsWith(SIGNATURE_ROOT.getId() + ".")) {
            return false;
        }
        try {
            final ASN1ObjectIdentifier oid = new ASN1ObjectIdentifier(algorithm);
            final AlgorithmIdentifier identifier = new DefaultSignatureAlgorithmIdentifierFinder().find(algorithm);
            if (!oid.equals(identifier.getAlgorithm()) || identifier.getParameters() != null) {
                return false;
            }
            Signature.getInstance(algorithm, "BC");
            return true;
        } catch (IllegalArgumentException | NoSuchAlgorithmException | NoSuchProviderException ex) {
            return false;
        }
    }
}
