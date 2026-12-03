package chijouProjects.cnhash.core;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

public class HashService {

    /** Retourne le SHA-256 du texte (UTF-8), en hexadécimal minuscule. */
    public String sha256Hex(String input) {
        Objects.requireNonNull(input, "input ne doit pas être null");
        Sha256 sha = new Sha256();
        sha.update(input.getBytes(StandardCharsets.UTF_8));
        return Sha256.toHex(sha.digest());
    }
}
