import java.beans.XMLEncoder;
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;
import org.cesecore.certificates.certificateprofile.CertificateProfile;
import org.cesecore.certificates.certificateprofile.CertificateProfileConstants;
public final class RootCaFixture {
    private static final String KEY="1.2.860.3.15.2.1.2.1", CURVE=KEY+".1", SIGN="1.2.860.3.15.2.1.2.2.2.2";
    private static void pem(Path file,String type,byte[] bytes)throws Exception{
        String value="-----BEGIN "+type+"-----\n"+java.util.Base64.getMimeEncoder(64,new byte[]{10}).encodeToString(bytes)+"\n-----END "+type+"-----\n";
        Files.write(file,value.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
    }
    private static CertificateProfile profile(int type) {
        CertificateProfile profile=new CertificateProfile(type);
        profile.setAvailableKeyAlgorithms(new String[]{KEY});
        profile.setAvailableEcCurves(new String[]{CURVE});
        return profile;
    }
    private static void save(CertificateProfile profile,Path file)throws Exception{
        try(XMLEncoder out=new XMLEncoder(Files.newOutputStream(file))){out.writeObject(profile.saveData());}
    }
    private static void createRequest(Path file, String subject, KeyPair key, BouncyCastleProvider bc)throws Exception {
        byte[] csr=new PKCS10CertificationRequestBuilder(new X500Name(subject),
            SubjectPublicKeyInfo.getInstance(key.getPublic().getEncoded())).build(
                new JcaContentSignerBuilder(SIGN).setProvider(bc).build(key.getPrivate())).getEncoded();
        pem(file,"CERTIFICATE REQUEST",csr);
    }
    public static void main(String[] args)throws Exception{
        Path output=Paths.get(args[0]);Files.createDirectories(output.resolve("root-profile"));Files.createDirectories(output.resolve("leaf-profile"));
        BouncyCastleProvider bc=new BouncyCastleProvider();Security.addProvider(bc);
        KeyPairGenerator generator=KeyPairGenerator.getInstance(KEY,bc);generator.initialize(new ECGenParameterSpec(CURVE));
        if(args.length>1 && "delta-leaf".equals(args[1])) {
            createRequest(output.resolve("delta-leaf-request.csr"),"CN=OzmstDeltaLeaf",generator.generateKeyPair(),bc);
            return;
        }
        KeyPair root=generator.generateKeyPair();
        pem(output.resolve("root-signing-private.pem"),"PRIVATE KEY",root.getPrivate().getEncoded());
        pem(output.resolve("root-signing-public.pem"),"PUBLIC KEY",root.getPublic().getEncoded());
        KeyPair leaf=generator.generateKeyPair();
        createRequest(output.resolve("root-leaf-request.csr"), "CN=OzmstRootEndEntity", leaf, bc);
        CertificateProfile rootProfile=profile(CertificateProfileConstants.CERTPROFILE_FIXED_ROOTCA);
        rootProfile.verifyKey(root.getPublic());save(rootProfile,output.resolve("root-profile/certprofile_OzmstRoot-7711.xml"));
        CertificateProfile leafProfile=profile(CertificateProfileConstants.CERTPROFILE_FIXED_ENDUSER);
        leafProfile.verifyKey(leaf.getPublic());save(leafProfile,output.resolve("leaf-profile/certprofile_OzmstRootLeaf-7712.xml"));
        System.out.println("Generated disposable OZmSt root signing key and public leaf CSR with explicit authorized profiles");
    }
}