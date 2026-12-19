import java.io.*;
import java.net.*;
import java.math.*;
import java.security.*;
import javax.crypto.spec.*;

public class TCPServer {
    private static final int PORT = 1234;
    public static void main(String[] args) throws Exception {
        System.out.println("Opening port " + PORT + ".........");
        try (ServerSocket serverSocket = new ServerSocket(PORT)) { /* Opens port and starts listening for clients */
            while (true) {
                try (Socket link = serverSocket.accept()) {
                    handleClient(link);
                } catch (IOException e) {
                    System.out.println("Connection error: " + e.getMessage());
                }
            }
        }

    }

 private static void handleClient(Socket link) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(link.getInputStream()));
        PrintWriter out = new PrintWriter(link.getOutputStream(), true);

        /* Diffie-Hellman key exchange */
        BigInteger q = new BigInteger(in.readLine());
        BigInteger a = new BigInteger(in.readLine());
        BigInteger ya = new BigInteger(in.readLine()); /* Receive client's public key */

        SecureRandom sr = new SecureRandom();
        BigInteger xb = new BigInteger(q.bitLength() - 1, sr); /* Generate server's private key */
        BigInteger yb = a.modPow(xb, q);

        out.println(yb); /* Send server's public key to client */

        BigInteger secret = ya.modPow(xb, q);
        SecretKeySpec aesKey = EncryptDecrypt.deriveKey(secret);

        System.out.println("Secret key with " + link.getInetAddress() + " is: " + secret); 

        /* Messaging loop */
        int numMessages = 0;
        String line = in.readLine();

        while (line != null) {

            String message = EncryptDecrypt.decrypt(line, aesKey);
            if (message.equals("close")) {
                break;
            }
            System.out.println("Message received: " + message);
            numMessages++;
            out.println(EncryptDecrypt.encrypt("Message" + numMessages + ":" + message, aesKey));
            line = in.readLine();
        }
        System.out.println("Client disconnected.");
    }
}
