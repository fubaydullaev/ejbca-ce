import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;
import java.security.SignatureException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertPathValidator;
import java.security.cert.CertStore;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.util.io.pem.PemReader;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Checks public EJBCA outputs for a synthetic software-token root rotation. */
public final class VerifySoftRotation {
    private static X509Certificate readCertificate(CertificateFactory factory, Path file) throws Exception {
        try (InputStream stream = Files.newInputStream(file)) {
            return (X509Certificate) factory.generateCertificate(stream);
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length != 3 && args.length != 5) {
            throw new IllegalArgumentException("Expected original root, renewed root, CRL and optionally leaf and CSR");
        }
        Security.addProvider(new BouncyCastleProvider());
        CertificateFactory factory = CertificateFactory.getInstance("X.509", "BC");
        X509Certificate original = readCertificate(factory, Path.of(args[0]));
        X509Certificate renewed = readCertificate(factory, Path.of(args[1]));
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
        if (args.length == 5) {
            X509Certificate leaf = readCertificate(factory, Path.of(args[3]));
            JcaPKCS10CertificationRequest request;
            try (PemReader reader = new PemReader(Files.newBufferedReader(Path.of(args[4])))) {
                request = new JcaPKCS10CertificationRequest(reader.readPemObject().getContent()).setProvider("BC");
            }
            if (!request.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider("BC").build(request.getPublicKey()))
                    || !Arrays.equals(request.getPublicKey().getEncoded(), leaf.getPublicKey().getEncoded())
                    || !renewed.getSigAlgOID().equals(leaf.getSigAlgOID()) || leaf.getBasicConstraints() >= 0) {
                throw new IllegalStateException("Unexpected enrollment key, CSR signature or leaf profile");
            }
            leaf.verify(renewed.getPublicKey(), "BC");
            try {
                leaf.verify(original.getPublicKey(), "BC");
                throw new IllegalStateException("Previous key verified the new leaf");
            } catch (SignatureException expected) {
                // Both roots have the same subject. The signature must distinguish them.
            }
            PKIXParameters policy = new PKIXParameters(Collections.singleton(new TrustAnchor(renewed, null)));
            policy.setRevocationEnabled(true);
            policy.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(Collections.singleton(crl))));
            CertPathValidator.getInstance("PKIX", "BC").validate(factory.generateCertPath(Collections.singletonList(leaf)), policy);
            System.out.println("CSR signature, issued key, previous-key rejection and revocation-enabled PKIX passed");
        }
    }
}
