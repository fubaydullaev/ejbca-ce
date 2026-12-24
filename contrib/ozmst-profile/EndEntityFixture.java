import java.beans.XMLEncoder;
import java.nio.file.*;
import java.util.Collections;
import org.ejbca.core.model.ra.raadmin.EndEntityProfile;
import org.cesecore.certificates.endentity.EndEntityConstants;
public class EndEntityFixture {
    public static void main(String[] args) throws Exception {
        int ca=Integer.parseInt(args[0]);
        int certificateProfile=args.length>2?Integer.parseInt(args[2]):7701;
        EndEntityProfile profile=new EndEntityProfile(true);
        profile.setAvailableCertificateProfileIds(Collections.singletonList(certificateProfile));
        profile.setDefaultCertificateProfile(certificateProfile);
        profile.setAvailableCAs(Collections.singletonList(ca));
        profile.setDefaultCA(ca);
        profile.setAvailableTokenTypes(Collections.singletonList(EndEntityConstants.TOKEN_USERGEN));
        profile.setDefaultTokenType(EndEntityConstants.TOKEN_USERGEN);
        try(XMLEncoder encoder=new XMLEncoder(Files.newOutputStream(Paths.get(args[1])))) {
            encoder.writeObject(profile.saveData());
        }
    }
}