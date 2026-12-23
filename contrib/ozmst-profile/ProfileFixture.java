import java.beans.XMLEncoder;
import java.io.*;
import java.nio.file.*;
import java.security.Security;
import java.security.PublicKey;
import java.util.Collections;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;
import org.bouncycastle.util.io.pem.PemReader;
import org.cesecore.certificates.certificate.IllegalKeyException;
import org.cesecore.certificates.certificateprofile.CertificateProfile;
import org.cesecore.certificates.certificateprofile.CertificateProfileConstants;
public class ProfileFixture {
    public static void main(String[] args) throws Exception {
        BouncyCastleProvider provider=new BouncyCastleProvider();Security.addProvider(provider);
        PublicKey key;
        try(PemReader reader=new PemReader(Files.newBufferedReader(Paths.get(args[0])))) {
            key=new JcaPKCS10CertificationRequest(reader.readPemObject().getContent()).setProvider(provider).getPublicKey();
        }
        CertificateProfile profile=new CertificateProfile(CertificateProfileConstants.CERTPROFILE_FIXED_ENDUSER);
        try {profile.verifyKey(key);throw new IllegalStateException("Unapproved algorithm accepted");}
        catch(IllegalKeyException expected){}
        profile.setAvailableKeyAlgorithms(new String[]{CertificateProfile.OZMST_ALGORITHM2_KEY_OID});
        profile.setAvailableEcCurves(new String[]{"1.2.860.3.15.2.1.2.1.2"});
        try {profile.verifyKey(key);throw new IllegalStateException("Unapproved curve accepted");}
        catch(IllegalKeyException expected){}
        profile.setAvailableEcCurves(new String[]{"1.2.860.3.15.2.1.2.1.1"});
        profile.verifyKey(key);
        try(XMLEncoder out=new XMLEncoder(Files.newOutputStream(Paths.get(args[1])))) {
            out.writeObject(profile.saveData());
        }
        System.out.println("EJBCA certificate profile accepts explicitly authorized synthetic OZmSt key and rejects missing algorithm/curve approval");
    }
}