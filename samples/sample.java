import java.security.KeyPairGenerator;
import java.security.MessageDigest;

public class sample {
    public static void main(String[] args) {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        MessageDigest md = MessageDigest.getInstance("SHA-1");
    }
}