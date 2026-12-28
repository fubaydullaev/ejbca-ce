import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;
import java.security.SignatureException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.Arrays;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Checks public EJBCA outputs for a synthetic software-token root rotation. */
public final class VerifySoftRotation {
    private static X509Certificate readRoot(CertificateFactory factory, Path file) throws Exception {
        try (InputStream stream = Files.newInputStream(file)) {
            return (X509Certificate) factory.generateCertificate(stream);
        }
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        CertificateFactory factory = CertificateFactory.getInstance("X.509", "BC");
        X509Certificate original = readRoot(factory, Path.of(args[0]));
        X509Certificate renewed = readRoot(factory, Path.of(args[1]));
        X509CRL crl;
        try (InputStream stream = Files.newInputStream(Path.of(args[2]))) {
            crl = (X509CRL) factory.generateCRL(stream);
        }
        original.verify(original.getPublicKey(), "BC");
        renewed.verify(renewed.getPublicKey(), "BC");
        crl.verify(renewed.getPublicKey(), "BC");
        SubjectPublicKeyInfo first = SubjectPublicKeyInfo.getInstance(original.getPublicKey().getEncoded());
        SubjectPublicKeyInfo second = SubjectPublicKeyInfo.getInstance(renewed.getPublicKey().getEncoded());
        if (!"1.2.860.3.15.2.1.2.1".equals(first.getAlgorithm().getAlgorithm().getId())
                || !first.getAlgorithm().equals(second.getAlgorithm())
                || Arrays.equals(first.getPublicKeyData().getBytes(), second.getPublicKeyData().getBytes())
                || !original.getSubjectX500Principal().equals(renewed.getSubjectX500Principal())
                || !renewed.getSubjectX500Principal().equals(crl.getIssuerX500Principal())
                || !original.getSigAlgOID().equals(renewed.getSigAlgOID())
                || !renewed.getSigAlgOID().equals(crl.getSigAlgOID())
                || original.getSerialNumber().equals(renewed.getSerialNumber())) {
            throw new IllegalStateException("Unexpected CA key, parameters, identity or certificate serial");
        }
        try {
            crl.verify(original.getPublicKey(), "BC");
            throw new IllegalStateException("Old CA public key verified the replacement CRL");
        } catch (SignatureException expected) {
            System.out.println("Root signing key changed, explicit parameters preserved, new CRL verified only with replacement key");
        }
    }
}
