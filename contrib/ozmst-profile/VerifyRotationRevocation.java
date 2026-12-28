import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;
import java.security.SignatureException;
import java.security.cert.CRLReason;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertStore;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateRevokedException;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Checks complete CRLs across a software CA key change with a stable issuer DN. */
public final class VerifyRotationRevocation {
    private final CertificateFactory factory = CertificateFactory.getInstance("X.509", "BC");
    private final Path directory;

    private VerifyRotationRevocation(Path directory) throws Exception {
        this.directory = directory;
    }

    private X509Certificate read(String name) throws Exception {
        try (InputStream input = Files.newInputStream(directory.resolve(name))) {
            return (X509Certificate) factory.generateCertificate(input);
        }
    }

    private X509CRL readCrl(String name) throws Exception {
        try (InputStream input = Files.newInputStream(directory.resolve(name))) {
            return (X509CRL) factory.generateCRL(input);
        }
    }

    private static BigInteger number(X509CRL crl) {
        return ASN1Integer.getInstance(ASN1OctetString.getInstance(crl.getExtensionValue("2.5.29.20")).getOctets()).getValue();
    }

    private void checkRollover(X509Certificate issuer, X509Certificate leaf, X509CRL crl, X509Certificate replacement,
            X509Certificate link, boolean revoked, boolean rejectSigner) throws Exception {
        PKIXParameters policy = new PKIXParameters(Collections.singleton(new TrustAnchor(issuer, null)));
        policy.setDate(readCrl("after.crl").getThisUpdate());
        policy.setSigProvider("BC");
        policy.setRevocationEnabled(true);
        policy.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(
                link == null ? Arrays.asList(crl, replacement, issuer) : Arrays.asList(crl, replacement, issuer, link))));
        try {
            CertPathValidator.getInstance("PKIX", "BC").validate(factory.generateCertPath(Collections.singletonList(leaf)), policy);
            if (revoked || rejectSigner) {
                throw new IllegalStateException("Unexpected previous leaf acceptance");
            }
        } catch (CertPathValidatorException failure) {
            if (rejectSigner && failure.getReason() == CertPathValidatorException.BasicReason.UNSPECIFIED
                    && failure.getCause() instanceof SignatureException) {
                System.out.println("Rejected unauthorized signer under original trust anchor");
                return;
            }
            if (!revoked || failure.getReason() != CertPathValidatorException.BasicReason.REVOKED || failure.getIndex() != 0) {
                throw failure;
            }
            System.out.println("BC PKIX verified the linked signer and rejected the revoked previous leaf");
        }
    }

    private void validate(X509Certificate issuer, X509Certificate leaf, X509CRL crl, X509Certificate signer)
            throws Exception {
        PKIXParameters policy = new PKIXParameters(new HashSet<>(Arrays.asList(new TrustAnchor(issuer, null), new TrustAnchor(signer, null))));
        policy.setDate(readCrl("after.crl").getThisUpdate());
        policy.setSigProvider("BC");
        policy.setRevocationEnabled(true);
        policy.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(Arrays.asList(crl, signer, issuer))));
        CertPathValidator.getInstance("PKIX", "SUN").validate(factory.generateCertPath(Collections.singletonList(leaf)), policy);
    }

    private void check(boolean linked, Path unrelated) throws Exception {
        X509Certificate oldRoot = read("old.pem");
        X509Certificate newRoot = read("new.pem");
        X509Certificate previous = read("PreviousLeaf.pem");
        X509Certificate current = read("CurrentLeaf.pem");
        X509CRL initial = readCrl("initial.crl");
        X509CRL before = readCrl("before.crl");
        X509CRL after = readCrl("after.crl");
        oldRoot.verify(oldRoot.getPublicKey(), "BC");
        newRoot.verify(newRoot.getPublicKey(), "BC");
        previous.verify(oldRoot.getPublicKey(), "BC");
        current.verify(newRoot.getPublicKey(), "BC");
        initial.verify(oldRoot.getPublicKey(), "BC");
        before.verify(newRoot.getPublicKey(), "BC");
        after.verify(newRoot.getPublicKey(), "BC");
        if (!oldRoot.getSubjectX500Principal().equals(newRoot.getSubjectX500Principal())
                || Arrays.equals(oldRoot.getPublicKey().getEncoded(), newRoot.getPublicKey().getEncoded())
                || previous.getSerialNumber().equals(current.getSerialNumber())
                || number(initial).compareTo(number(before)) >= 0 || number(before).compareTo(number(after)) >= 0
                || before.isRevoked(previous) || after.isRevoked(current) || !after.isRevoked(previous)
                || after.getRevokedCertificate(previous).getRevocationReason() != CRLReason.KEY_COMPROMISE) {
            throw new IllegalStateException("Invalid rotation or revocation transition");
        }
        validate(oldRoot, previous, initial, oldRoot);
        validate(newRoot, current, before, newRoot);
        validate(newRoot, current, after, newRoot);
        System.out.println("Verified CRLs " + number(initial) + ", " + number(before) + ", " + number(after)
                + " and current-key validation before and after revocation");
        if (linked) {
            X509Certificate link = read("link.der");
            link.verify(oldRoot.getPublicKey(), "BC");
            if (!Arrays.equals(link.getPublicKey().getEncoded(), newRoot.getPublicKey().getEncoded())) {
                throw new IllegalStateException("Link does not certify replacement key");
            }
            if (unrelated != null) {
                VerifyRotationRevocation other = new VerifyRotationRevocation(unrelated);
                X509Certificate stranger = other.read("new.pem");
                X509CRL foreign = other.readCrl("before.crl");
                stranger.verify(stranger.getPublicKey(), "BC");
                foreign.verify(stranger.getPublicKey(), "BC");
                stranger.checkValidity(after.getThisUpdate());
                if (!oldRoot.getSubjectX500Principal().equals(stranger.getSubjectX500Principal())
                        || !stranger.getSubjectX500Principal().equals(foreign.getIssuerX500Principal())
                        || foreign.getThisUpdate().after(after.getThisUpdate())
                        || !foreign.getNextUpdate().after(after.getThisUpdate())
                        || Arrays.equals(stranger.getPublicKey().getEncoded(), oldRoot.getPublicKey().getEncoded())
                        || Arrays.equals(stranger.getPublicKey().getEncoded(), newRoot.getPublicKey().getEncoded())) {
                    throw new IllegalArgumentException("Expected distinct same-name signer with a current CRL");
                }
                validate(stranger, other.read("CurrentLeaf.pem"), foreign, stranger);
                checkRollover(oldRoot, previous, foreign, stranger, link, false, true);
            }
            checkRollover(oldRoot, previous, before, newRoot, null, false, true);
            checkRollover(oldRoot, previous, before, newRoot, link, false, false);
            checkRollover(oldRoot, previous, after, newRoot, link, true, false);
        }
        // Both self-signed roots are independently trusted in this synthetic deployment.
        validate(oldRoot, previous, before, newRoot);
        try {
            validate(oldRoot, previous, before, oldRoot);
            throw new IllegalStateException("Previous key alone authorized the new CRL");
        } catch (CertPathValidatorException failure) {
            if (failure.getReason() != CertPathValidatorException.BasicReason.UNDETERMINED_REVOCATION_STATUS) {
                throw failure;
            }
        }
        try {
            validate(oldRoot, previous, after, newRoot);
            throw new IllegalStateException("Revoked previous leaf accepted");
        } catch (CertPathValidatorException expected) {
            if (expected.getReason() != CertPathValidatorException.BasicReason.REVOKED
                    || !(expected.getCause() instanceof CertificateRevokedException)
                    || ((CertificateRevokedException) expected.getCause()).getRevocationReason() != CRLReason.KEY_COMPROMISE) {
                throw expected;
            }
            System.out.println("Previous leaf accepted before revocation, then rejected for key compromise");
        }
    }

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        if (args.length != 1 && (args.length < 2 || args.length > 3 || !"--linked".equals(args[1]))) {
            throw new IllegalArgumentException("Expected results directory and optional --linked [unrelated-directory]");
        }
        new VerifyRotationRevocation(Path.of(args[0])).check(args.length >= 2, args.length == 3 ? Path.of(args[2]) : null);
    }
}
