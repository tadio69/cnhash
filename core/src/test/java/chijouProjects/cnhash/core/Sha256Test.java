package chijouProjects.cnhash.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Random;

import org.junit.jupiter.api.Test;

/**
 * La JVM ({@link MessageDigest}) sert ici d'oracle de test uniquement : elle ne calcule jamais de hash en production.
 */
public class Sha256Test {
    private static byte[] jdk(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- vecteurs officiels (FIPS 180-4 / NIST) ----

    @Test
    void emptyString() {
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", Sha256.hashHex(""));
    }

    @Test
    void abc() {
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", Sha256.hashHex("abc"));
    }

    @Test
    void nist448bits() {
        assertEquals("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
                Sha256.hashHex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"));
    }

    @Test
    void nist896bits() {
        assertEquals("cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
                Sha256.hashHex("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"));
    }

    @Test
    void oneMillionA() {
        byte[] data = new byte[1_000_000];
        java.util.Arrays.fill(data, (byte) 'a');
        assertEquals("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0", Sha256.toHex(Sha256.hash(data)));
    }

    // ---- frontières du rembourrage : 0..300 octets, dont 55/56/63/64/65/119/120 ----

    @Test
    void everyLengthFrom0To300MatchesJdk() {
        Random rnd = new Random(42);
        for (int len = 0; len <= 300; len++) {
            byte[] data = new byte[len];
            rnd.nextBytes(data);
            assertArrayEquals(jdk(data), Sha256.hash(data), "longueur " + len);
        }
    }

    // ---- entrées aléatoires ----

    @Test
    void tenThousandRandomInputsMatchJdk() {
        Random rnd = new Random(2026);
        for (int i = 0; i < 10_000; i++) {
            byte[] data = new byte[rnd.nextInt(5000)];
            rnd.nextBytes(data);
            assertArrayEquals(jdk(data), Sha256.hash(data), "entrée n°" + i);
        }
    }

    // ---- flux : découpage arbitraire des updates ----

    @Test
    void randomChunkingGivesSameResult() {
        Random rnd = new Random(7);
        for (int i = 0; i < 500; i++) {
            byte[] data = new byte[rnd.nextInt(2000)];
            rnd.nextBytes(data);
            Sha256 sha = new Sha256();
            int pos = 0;
            while (pos < data.length) {
                int n = Math.min(rnd.nextInt(130), data.length - pos); // inclut des morceaux de 0 octet
                sha.update(data, pos, n);
                pos += n;
            }
            assertArrayEquals(jdk(data), sha.digest());
        }
    }

    @Test
    void largeStreamIsHashedWithoutLoadingItInMemory() throws IOException {
        final long size = 300L * 1024 * 1024; // 300 Mo générés à la volée
        InputStream in = new InputStream() {
            long left = size;
            @Override public int read() { return left-- > 0 ? 0x5a : -1; }
            @Override public int read(byte[] b, int off, int len) {
                if (left <= 0) return -1;
                int n = (int) Math.min(len, left);
                java.util.Arrays.fill(b, off, off + n, (byte) 0x5a);
                left -= n;
                return n;
            }
        };
        MessageDigest md;
        try { md = MessageDigest.getInstance("SHA-256"); } catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
        byte[] block = new byte[1 << 20];
        java.util.Arrays.fill(block, (byte) 0x5a);
        for (long done = 0; done < size; done += block.length) md.update(block, 0, (int) Math.min(block.length, size - done));
        assertArrayEquals(md.digest(), Sha256.hash(in));
    }

    // ---- UTF-8, réutilisation, robustesse ----

    @Test
    void utf8AccentsAndEmojisMatchJdk() {
        String s = "Équipe cnhash — bonjour ça va ? 😀 日本語";
        assertArrayEquals(jdk(s.getBytes(StandardCharsets.UTF_8)), Sha256.hash(s.getBytes(StandardCharsets.UTF_8)));
        assertEquals(Sha256.toHex(jdk(s.getBytes(StandardCharsets.UTF_8))), Sha256.hashHex(s));
    }

    @Test
    void instanceIsReusableAfterDigest() {
        Sha256 sha = new Sha256();
        sha.update("premier".getBytes(StandardCharsets.UTF_8)).digest();
        assertArrayEquals(jdk("abc".getBytes(StandardCharsets.UTF_8)), sha.update("abc".getBytes(StandardCharsets.UTF_8)).digest());
    }

    @Test
    void invalidRangeIsRejected() {
        Sha256 sha = new Sha256();
        assertThrows(IndexOutOfBoundsException.class, () -> sha.update(new byte[4], 2, 3));
        assertThrows(IndexOutOfBoundsException.class, () -> sha.update(new byte[4], -1, 1));
    }

    @Test
    void streamOverloadMatchesArray() throws IOException {
        byte[] data = "contenu de fichier".getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(Sha256.hash(data), Sha256.hash(new ByteArrayInputStream(data)));
    }

}
