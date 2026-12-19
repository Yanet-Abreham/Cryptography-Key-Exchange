import java.io.*;
import java.math.*;
import java.net.*;
import java.security.*;
import javax.crypto.spec.*;

public class TCPClient {

    private static final int PORT = 1234;
    private static final int KEY_LENGTH = 64; /* Size in bits of the prime q */
    public static void main(String[] args) throws Exception {

        InetAddress host = null;
        try {
            host = InetAddress.getLocalHost(); /* Returns address of the local host so both client and server can communicate */
        } catch (UnknownHostException e) {
            System.out.println("Host id not found!");
            System.exit(-1);
        }

        try (Socket link = new Socket(host, PORT)) { /* Server is waiting in accept() to connect */

            BufferedReader in = new BufferedReader(new InputStreamReader(link.getInputStream()));
            PrintWriter out = new PrintWriter(link.getOutputStream(), true);
            BufferedReader userentry = new BufferedReader(new InputStreamReader(System.in)); /* Read user input from keyboard */

            /* Diffie-Hellman key exchange */
            SecureRandom sr = new SecureRandom();
            BigInteger q = new BigInteger(KEY_LENGTH, 10, sr);
            BigInteger a = new BigInteger(KEY_LENGTH - 1, sr);
            BigInteger xa = new BigInteger(KEY_LENGTH - 1, sr); /* Generate client's private key */
            BigInteger ya = a.modPow(xa, q); /* Calculate client's public key */
            
            /* Sends the three public values to the server */
            out.println(q);
            out.println(a);
            out.println(ya);

            BigInteger yb = new BigInteger(in.readLine());
            BigInteger secret = yb.modPow(xa, q);
            SecretKeySpec aesKey = EncryptDecrypt.deriveKey(secret);
            System.out.println("The secret key is: " + secret);
            String message;

            do {
                System.out.print("Enter message:");
                message = userentry.readLine();
                out.println(EncryptDecrypt.encrypt(message, aesKey));
                if (message.equals("close")) {
                    break;
                }
                String response = EncryptDecrypt.decrypt(in.readLine(), aesKey);
                System.out.println("\nSERVER>" + response);
            } while (true);
        } catch (IOException e) {
            System.out.println("Message is not sent.");
        }
    }
}