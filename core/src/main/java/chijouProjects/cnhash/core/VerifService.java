package chijouProjects.cnhash.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

public class VerifService {

    private static final Pattern SHA256_HEX = Pattern.compile("[0-9a-f]{64}");

    private final HashService hashService;

    public VerifService(HashService hashService) {
        this.hashService = Objects.requireNonNull(hashService);
    }

    /**
     * @return true si le hash de input est égal à expectedHex
     * @throws IllegalArgumentException si expectedHex n'est pas un SHA-256 hexadécimal (64 caractères)
     */
    public boolean matches(String input, String expectedHex) {
        Objects.requireNonNull(input, "input ne doit pas être null");
        Objects.requireNonNull(expectedHex, "expectedHex ne doit pas être null");

        String expected = expectedHex.trim().toLowerCase(Locale.ROOT);
        if (!SHA256_HEX.matcher(expected).matches()) {
            throw new IllegalArgumentException("Hash attendu invalide : 64 caractères hexadécimaux requis");
        }
        String actual = hashService.sha256Hex(input);
        return MessageDigest.isEqual(
                actual.getBytes(StandardCharsets.US_ASCII),
                expected.getBytes(StandardCharsets.US_ASCII));
    }
}
