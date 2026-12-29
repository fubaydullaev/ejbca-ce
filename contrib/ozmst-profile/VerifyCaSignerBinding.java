import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.cert.X509CRL;
import java.util.Arrays;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.util.io.pem.PemReader;

/** Offline control for the two-token CA binding deployment. */
public final class VerifyCaSignerBinding {
    private static byte[] pem(Path file) throws Exception {
        try (PemReader reader = new PemReader(Files.newBufferedReader(file))) {
            return reader.readPemObject().getContent();
        }
    }

    public static void main(String[] args) throws Exception {
        Path dir = Path.of(args[0]);
        var bc = new BouncyCastleProvider();
        Security.addProvider(bc);
        var cf = CertificateFactory.getInstance("X.509", bc);
        X509Certificate ca;
        try (InputStream input = Files.newInputStream(dir.resolve("root.pem"))) {
            ca = (X509Certificate)cf.generateCertificate(input);
        }
        ca.verify(ca.getPublicKey(), bc);
        String algorithm = "1.2.860.3.15.2.1.2.2.2.2";
        var other = new JcaPEMKeyConverter().setProvider(bc).getPublicKey(
                SubjectPublicKeyInfo.getInstance(pem(dir.resolve("alternate.pem"))));
        if (ca.getBasicConstraints() < 0 || !algorithm.equals(ca.getSigAlgOID())
                || Arrays.equals(ca.getPublicKey().getEncoded(), other.getEncoded())) {
            throw new IllegalStateException("Expected distinct test signers");
        }
        for (String stage : new String[]{"root", "restored"}) {
            X509Certificate leaf;
            try (InputStream input = Files.newInputStream(dir.resolve(stage + "-leaf.pem"))) {
                leaf = (X509Certificate)cf.generateCertificate(input);
            }
            String request = stage.equals("root") ? "root" : "delta";
            var csr = new PKCS10CertificationRequest(pem(dir.resolve(request + "-leaf-request.csr")));
            if (!csr.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider(bc).build(csr.getSubjectPublicKeyInfo()))
                    || !Arrays.equals(csr.getSubjectPublicKeyInfo().getEncoded(), leaf.getPublicKey().getEncoded())
                    || !ca.getSubjectX500Principal().equals(leaf.getIssuerX500Principal())
                    || !algorithm.equals(leaf.getSigAlgOID())) {
                throw new IllegalStateException("Unexpected issuance for " + stage);
            }
            leaf.verify(ca.getPublicKey(), bc);
            try {
                leaf.verify(other, bc);
                throw new IllegalStateException("Alternate key verified " + stage);
            } catch (java.security.SignatureException expected) {
                // Only a signature mismatch counts.
            }
        }
        if (Files.mismatch(dir.resolve("initial.crl"), dir.resolve("during.crl")) != -1) {
            throw new IllegalStateException("Published CRL changed during mismatch");
        }
        int number = 0;
        for (String stage : new String[]{"initial", "restored"}) {
            X509CRL list;
            try (InputStream input = Files.newInputStream(dir.resolve(stage + ".crl"))) {
                list = (X509CRL)cf.generateCRL(input);
            }
            list.verify(ca.getPublicKey(), bc);
            var extension = new X509CRLHolder(list.getEncoded()).getExtension(Extension.cRLNumber);
            if (!algorithm.equals(list.getSigAlgOID()) || !ca.getSubjectX500Principal().equals(list.getIssuerX500Principal())
                    || CRLNumber.getInstance(extension.getParsedValue()).getCRLNumber().intValueExact() != ++number) {
                throw new IllegalStateException("Unexpected issuer or list sequence");
            }
            try {
                list.verify(other, bc);
                throw new IllegalStateException("Alternate key verified CRL");
            } catch (java.security.SignatureException expected) {
                // A failed publication must not consume a list number.
            }
        }
        System.out.println("Both requests, leaves and lists verified. Rejected alternate key. CRL sequence 1, 1, 2.");
    }
}
