import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.Security;
import java.security.cert.*;
import java.util.Arrays;
import java.util.Collections;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.jcajce.PKIXExtendedParameters;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.util.io.pem.PemReader;

public final class VerifyRootCaDeployment {
    private static final String SIGNATURE = "1.2.860.3.15.2.1.2.2.2.2";

    private static void check(boolean condition, String failure) {
        if (!condition) {
            throw new IllegalStateException(failure);
        }
    }

    private static X509Certificate certificate(CertificateFactory factory, Path path) throws Exception {
        try (InputStream in = Files.newInputStream(path)) {
            return (X509Certificate)factory.generateCertificate(in);
        }
    }

    private static X509CRL crl(CertificateFactory factory, Path path) throws Exception {
        try (InputStream in = Files.newInputStream(path)) {
            return (X509CRL)factory.generateCRL(in);
        }
    }

    private static void validate(BouncyCastleProvider provider, CertificateFactory factory,
            X509Certificate root, X509Certificate leaf, boolean deltas, X509CRL... crls) throws Exception {
        PKIXParameters policy = new PKIXParameters(Collections.singleton(new TrustAnchor(root, null)));
        policy.setRevocationEnabled(true);
        policy.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(
                Arrays.asList(crls))));
        CertPath path = factory.generateCertPath(Collections.singletonList(leaf));
        PKIXExtendedParameters options = new PKIXExtendedParameters.Builder(policy).setUseDeltasEnabled(deltas).build();
        CertPathValidator.getInstance("PKIX", provider).validate(path, options);
    }

    private static void requireRevocation(BouncyCastleProvider provider, CertificateFactory factory,
            X509Certificate root, X509Certificate leaf, boolean deltas, X509CRL... lists) throws Exception {
        try {
            validate(provider, factory, root, leaf, deltas, lists);
            throw new IllegalStateException("Path with revoked leaf accepted");
        } catch (CertPathValidatorException expected) {
            check(expected.getIndex() == 0 &&
                    (expected.getReason() == CertPathValidatorException.BasicReason.REVOKED ||
                     String.valueOf(expected.getMessage()).startsWith("Certificate revocation after ")),
                    "Unexpected path failure: " + expected);
        }
    }

    public static void main(String[] args) throws Exception {
        Path results = Paths.get(args[0]);
        BouncyCastleProvider provider = new BouncyCastleProvider();
        Security.addProvider(provider);
        CertificateFactory factory = CertificateFactory.getInstance("X.509", provider);
        boolean deltaSerial = args.length > 1 && "delta-serial".equals(args[1]);
        X509Certificate leaf = certificate(factory, results.resolve(deltaSerial ? "ozmst-delta-leaf.pem" : "ozmst-root-leaf.pem"));
        if (args.length > 1 && ("serial".equals(args[1]) || deltaSerial)) {
            System.out.println(leaf.getSerialNumber().toString(16));
            return;
        }

        X509Certificate root = certificate(factory, results.resolve("ozmst-root-ca.pem"));
        check(SIGNATURE.equals(root.getSigAlgOID()) && SIGNATURE.equals(leaf.getSigAlgOID()), "Unexpected CA or leaf signature OID");
        check(root.getSubjectX500Principal().equals(root.getIssuerX500Principal())
                && root.getSubjectX500Principal().equals(leaf.getIssuerX500Principal()), "Incorrect CA linkage");
        boolean[] usage = root.getKeyUsage();
        check(root.getBasicConstraints() >= 0 && usage != null && usage.length > 6 && usage[5] && usage[6],
                "Root lacks certificate and CRL signing authorization");
        root.verify(root.getPublicKey(), provider);
        leaf.verify(root.getPublicKey(), provider);

        try (PemReader reader = new PemReader(Files.newBufferedReader(results.resolve("root-leaf-request.csr")))) {
            JcaPKCS10CertificationRequest csr = new JcaPKCS10CertificationRequest(reader.readPemObject().getContent())
                    .setProvider(provider);
            check(SIGNATURE.equals(csr.getSignatureAlgorithm().getAlgorithm().getId())
                    && Arrays.equals(csr.getPublicKey().getEncoded(), leaf.getPublicKey().getEncoded()), "Issued leaf key differs from CSR");
            check(csr.isSignatureValid(new JcaContentVerifierProviderBuilder().setProvider(provider).build(csr.getPublicKey())),
                    "Leaf CSR signature invalid");
        }

        X509CRL initial = crl(factory, results.resolve("ozmst-initial.crl"));
        X509CRL revoked = crl(factory, results.resolve("ozmst-revoked.crl"));
        check(SIGNATURE.equals(initial.getSigAlgOID()) && SIGNATURE.equals(revoked.getSigAlgOID()), "Unexpected CRL signature OID");
        initial.verify(root.getPublicKey(), provider);
        revoked.verify(root.getPublicKey(), provider);
        check(initial.getRevokedCertificate(leaf) == null, "Initial CRL wrongly revokes leaf");
        X509CRLEntry entry = revoked.getRevokedCertificate(leaf);
        check(entry != null && entry.getRevocationReason() == CRLReason.KEY_COMPROMISE, "Updated CRL lacks the leaf revocation reason");
        validate(provider, factory, root, leaf, false, initial);
        requireRevocation(provider, factory, root, leaf, false, revoked);
        System.out.println("OZmSt root, issued leaf, CSR, both CRL signatures and PKIX accept/revoke verified");
        if (Files.isRegularFile(results.resolve("ozmst-delta.crl"))) {
            X509Certificate deltaLeaf = certificate(factory, results.resolve("ozmst-delta-leaf.pem"));
            deltaLeaf.verify(root.getPublicKey(), provider);
            X509CRL base = crl(factory, results.resolve("ozmst-delta-base.crl"));
            X509CRL delta = crl(factory, results.resolve("ozmst-delta.crl"));
            base.verify(root.getPublicKey(), provider);
            delta.verify(root.getPublicKey(), provider);
            check(!deltaLeaf.getSerialNumber().equals(leaf.getSerialNumber())
                    && deltaLeaf.getIssuerX500Principal().equals(root.getSubjectX500Principal())
                    && SIGNATURE.equals(deltaLeaf.getSigAlgOID()), "Expected a distinct second leaf from this CA");
            X509CRLEntry update = delta.getRevokedCertificate(deltaLeaf);
            check(base.getRevokedCertificate(deltaLeaf) == null && update != null
                    && update.getRevocationReason() == CRLReason.KEY_COMPROMISE,
                    "Expected a new key-compromise entry in the delta");
            validate(provider, factory, root, deltaLeaf, false, base);
            requireRevocation(provider, factory, root, deltaLeaf, true, base, delta);
            requireRevocation(provider, factory, root, leaf, true, base, delta);
            System.out.println("Signed complete-plus-delta CRL path rejected the second leaf only after applying the delta");
        }
    }
}