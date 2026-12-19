import javax.crypto.*;
import javax.crypto.spec.*;
import java.math.*;
import java.security.*;
import java.util.*;
import java.nio.charset.StandardCharsets;

public class EncryptDecrypt {
    /* Derive Key */
    public static SecretKeySpec deriveKey(BigInteger secret) throws GeneralSecurityException {
        MessageDigest hashfun = MessageDigest.getInstance("SHA-256");
        byte[] keyBytes = hashfun.digest(secret.toByteArray());
        return new SecretKeySpec(Arrays.copyOf(keyBytes, 16), "AES");
    }

    /* Encryption */
    public static String encrypt(String plaintext, SecretKeySpec key) throws GeneralSecurityException{
        byte[] InitializationVector = new byte[16];
        new SecureRandom().nextBytes(InitializationVector);

        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(InitializationVector));

        byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        byte[] combined = new byte[InitializationVector.length + ciphertext.length];
        System.arraycopy(InitializationVector, 0, combined, 0, InitializationVector.length);
        System.arraycopy(ciphertext, 0, combined, InitializationVector.length, ciphertext.length);
        return Base64.getEncoder().encodeToString(combined);
    }
    /* Decryption */
    public static String decrypt(String encoded, SecretKeySpec key) throws GeneralSecurityException{
        byte[] combined = Base64.getDecoder().decode(encoded);
        byte[] InitializationVector = Arrays.copyOfRange(combined, 0, 16);
        byte[] ciphertext = Arrays.copyOfRange(combined, 16, combined.length);

        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(InitializationVector));
        return new String(cipher.doFinal(ciphertext), StandardCharsets.UTF_8);
    } 
    public static void main(String[] args) throws Exception {
    SecretKeySpec key = deriveKey(new BigInteger("123456789"));

    String encrypted = encrypt("hello", key);
    System.out.println("Encrypted: " + encrypted);

    String decrypted = decrypt(encrypted, key);
    System.out.println("Decrypted: " + decrypted);
}
}
