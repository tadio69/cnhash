package chijouProjects.cnhash.core;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * Implémentation de SHA-256 (FIPS 180-4) écrite pour cnhash.
 *
 * <p>Structure, dans l'ordre des notes de cours :
 * <ol>
 *   <li>constantes et valeurs initiales ({@link #H0}, {@link #K}) ;</li>
 *   <li>pré-traitement : rembourrage de bits puis taille sur 64 bits ({@link #digest()}) ;</li>
 *   <li>calcul des mots W0..W63 et fonction de compression à 64 tours ({@link #compress(byte[], int)}).</li>
 * </ol>
 *
 * <p>Usage en flux : {@code update(...)} autant de fois que nécessaire, puis {@code digest()}.
 * Une instance n'est pas thread-safe ; elle est réutilisable après {@code digest()} ou {@link #reset()}.
 */

public class Sha256 {
    /** Taille d'un bloc, en octets (512 bits). */
    private static final int BLOCK = 64;

    /** 32 premiers bits des parties fractionnaires des racines carrées des 8 premiers nombres premiers. */
    private static final int[] H0 = {
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    /** 32 premiers bits des parties fractionnaires des racines cubiques des 64 premiers nombres premiers. */
    private static final int[] K = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private final int[] state = new int[8];   // hash intermédiaire (a..h)
    private final int[] w = new int[64];      // mots W0..W63
    private final byte[] buffer = new byte[BLOCK]; // bloc en cours de remplissage
    private int bufferLen;                    // octets présents dans buffer
    private long totalBytes;                  // longueur totale du message, en octets

    public Sha256() {
        reset();
    }

    /** Remet l'instance à l'état initial. */
    public void reset() {
        System.arraycopy(H0, 0, state, 0, 8);
        bufferLen = 0;
        totalBytes = 0;
    }

    // ------------------------------------------------------------------ API en flux

    public Sha256 update(byte[] data) {
        return update(data, 0, data.length);
    }

    public Sha256 update(byte[] data, int off, int len) {
        if (off < 0 || len < 0 || off > data.length - len) {
            throw new IndexOutOfBoundsException("off=" + off + ", len=" + len + ", data.length=" + data.length);
        }
        totalBytes = Math.addExact(totalBytes, len);
        int pos = off;
        int remaining = len;

        // 1. compléter un bloc déjà entamé
        if (bufferLen > 0) {
            int take = Math.min(BLOCK - bufferLen, remaining);
            System.arraycopy(data, pos, buffer, bufferLen, take);
            bufferLen += take;
            pos += take;
            remaining -= take;
            if (bufferLen == BLOCK) {
                compress(buffer, 0);
                bufferLen = 0;
            }
        }
        // 2. traiter les blocs entiers directement depuis la source (sans copie)
        while (remaining >= BLOCK) {
            compress(data, pos);
            pos += BLOCK;
            remaining -= BLOCK;
        }
        // 3. garder le reste pour plus tard
        if (remaining > 0) {
            System.arraycopy(data, pos, buffer, 0, remaining);
            bufferLen = remaining;
        }
        return this;
    }

    /** Termine le calcul (rembourrage + taille) et renvoie les 32 octets du hash. L'instance est ensuite remise à zéro. */
    public byte[] digest() {
        long bitLength = totalBytes * 8L; // < 2^64 tant que totalBytes < 2^61 : toujours vrai pour un long positif

        // pré-traitement 1 : bit '1' (0x80), puis P bits à 0
        buffer[bufferLen++] = (byte) 0x80;
        if (bufferLen > BLOCK - 8) {          // pas la place pour les 8 octets de taille : bloc supplémentaire
            java.util.Arrays.fill(buffer, bufferLen, BLOCK, (byte) 0);
            compress(buffer, 0);
            bufferLen = 0;
        }
        java.util.Arrays.fill(buffer, bufferLen, BLOCK - 8, (byte) 0);

        // pré-traitement 2 : longueur du message d'origine, en bits, sur 64 bits (grand-boutiste)
        for (int i = 0; i < 8; i++) {
            buffer[BLOCK - 1 - i] = (byte) (bitLength >>> (8 * i));
        }
        compress(buffer, 0);

        byte[] out = new byte[32];
        for (int i = 0; i < 8; i++) {
            out[4 * i]     = (byte) (state[i] >>> 24);
            out[4 * i + 1] = (byte) (state[i] >>> 16);
            out[4 * i + 2] = (byte) (state[i] >>> 8);
            out[4 * i + 3] = (byte) state[i];
        }
        reset();
        return out;
    }

    // ------------------------------------------------------------------ raccourcis

    public static byte[] hash(byte[] data) {
        return new Sha256().update(data).digest();
    }

    /** SHA-256 d'un texte encodé en UTF-8, en hexadécimal minuscule (64 caractères). */
    public static String hashHex(String text) {
        return toHex(hash(text.getBytes(StandardCharsets.UTF_8)));
    }

    /** SHA-256 d'un flux, lu par blocs : la mémoire utilisée ne dépend pas de la taille du flux. */
    public static byte[] hash(InputStream in) throws IOException {
        Sha256 sha = new Sha256();
        byte[] chunk = new byte[8192];
        int n;
        while ((n = in.read(chunk)) != -1) {
            sha.update(chunk, 0, n);
        }
        return sha.digest();
    }

    public static String toHex(byte[] bytes) {
        char[] c = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xff;
            c[2 * i] = HEX[v >>> 4];
            c[2 * i + 1] = HEX[v & 0x0f];
        }
        return new String(c);
    }

    // ------------------------------------------------------------------ fonction de compression

    /** Traite un bloc de 512 bits situé à {@code data[off..off+63]}. */
    private void compress(byte[] data, int off) {
        // W0..W15 : le bloc lu en 16 mots de 32 bits (grand-boutiste)
        for (int t = 0; t < 16; t++) {
            int i = off + 4 * t;
            w[t] = (data[i] & 0xff) << 24 | (data[i + 1] & 0xff) << 16 | (data[i + 2] & 0xff) << 8 | (data[i + 3] & 0xff);
        }
        // W16..W63 : Wt = σ1(Wt-2) + Wt-7 + σ0(Wt-15) + Wt-16  (addition modulo 2^32 : débordement natif des int)
        for (int t = 16; t < 64; t++) {
            int x15 = w[t - 15];
            int x2 = w[t - 2];
            int s0 = Integer.rotateRight(x15, 7) ^ Integer.rotateRight(x15, 18) ^ (x15 >>> 3);
            int s1 = Integer.rotateRight(x2, 17) ^ Integer.rotateRight(x2, 19) ^ (x2 >>> 10);
            w[t] = w[t - 16] + s0 + w[t - 7] + s1;
        }

        int a = state[0], b = state[1], c = state[2], d = state[3];
        int e = state[4], f = state[5], g = state[6], h = state[7];

        // 64 tours
        for (int t = 0; t < 64; t++) {
            int bigS1 = Integer.rotateRight(e, 6) ^ Integer.rotateRight(e, 11) ^ Integer.rotateRight(e, 25);
            int ch = (e & f) ^ (~e & g);
            int t1 = h + bigS1 + ch + K[t] + w[t];
            int bigS0 = Integer.rotateRight(a, 2) ^ Integer.rotateRight(a, 13) ^ Integer.rotateRight(a, 22);
            int maj = (a & b) ^ (a & c) ^ (b & c);
            int t2 = bigS0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + t1;      // E' = D + T1
            d = c;
            c = b;
            b = a;
            a = t1 + t2;     // A' = T1 + T2
        }

        // addition au hash intermédiaire précédent (et non au bloc Mi)
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

}
