import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Base64;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Verify an isolated EJBCA fixture before deriving its RFC 4387 distribution query. */
public final class VerifyCrlStore {
    private static BigInteger number(X509CRL list, String oid) {
        byte[] encoded = list.getExtensionValue(oid);
        return encoded == null ? null :
            ASN1Integer.getInstance(ASN1OctetString.getInstance(encoded).getOctets()).getValue();
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 1) throw new IllegalArgumentException("Expected a public evidence directory");
        Path dir = Path.of(args[0]);
        var provider = new BouncyCastleProvider();
        var factory = CertificateFactory.getInstance("X.509", provider);
        X509Certificate ca;
        try (InputStream in = Files.newInputStream(dir.resolve("root.pem"))) {
            ca = (X509Certificate)factory.generateCertificate(in);
        }
        ca.verify(ca.getPublicKey(), provider);
        String signature = "1.2.860.3.15.2.1.2.2.2.2";
        if (!signature.equals(ca.getSigAlgOID()) || ca.getBasicConstraints() < 0 ||
            !ca.getIssuerX500Principal().equals(ca.getSubjectX500Principal())) {
            throw new IllegalArgumentException("Expected explicit self-signed synthetic CA");
        }
        int expected = 0;
        for (String file : new String[]{"initial.crl", "complete.crl", "delta.crl"}) {
            byte[] der = Files.readAllBytes(dir.resolve(file));
            X509CRL crl = (X509CRL)factory.generateCRL(new java.io.ByteArrayInputStream(der));
            crl.verify(ca.getPublicKey(), provider);
            ++expected;
            if (!Arrays.equals(der, crl.getEncoded()) || !signature.equals(crl.getSigAlgOID()) ||
                !ca.getSubjectX500Principal().equals(crl.getIssuerX500Principal()) ||
                !BigInteger.valueOf(expected).equals(number(crl, Extension.cRLNumber.getId()))) {
                throw new IllegalArgumentException("Wrong encoding, issuer or number for " + file);
            }
            String indicator = Extension.deltaCRLIndicator.getId();
            BigInteger base = number(crl, indicator);
            if (expected == 3 ? !BigInteger.TWO.equals(base) || !crl.getCriticalExtensionOIDs().contains(indicator)
                              : base != null) {
                throw new IllegalArgumentException("Unexpected delta base in " + file);
            }
        }
        // The servlet expects percent-encoded ordinary Base64 for the issuer index.
        byte[] index = MessageDigest.getInstance("SHA-1").digest(ca.getSubjectX500Principal().getEncoded());
        System.out.println(Base64.getEncoder().encodeToString(index));
    }
}
