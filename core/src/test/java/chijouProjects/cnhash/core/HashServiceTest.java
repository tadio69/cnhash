package chijouProjects.cnhash.core;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

public class HashServiceTest {

    private final HashService service = new HashService();

    @Test
    void videDonneLeVecteurNist() {
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                service.sha256Hex(""));
    }

    @Test
    void abcDonneLeVecteurNist() {
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                service.sha256Hex("abc"));
    }

    @Test
    void determinisme() {
        assertEquals(service.sha256Hex("cnhash"), service.sha256Hex("cnhash"));
    }

    @Test
    void effetAvalanche() {
        assertNotEquals(service.sha256Hex("cnhash"), service.sha256Hex("cnhasH"));
    }

    @Test
    void sortieMinusculeDe64Caracteres() {
        String h = service.sha256Hex("é€😀");
        assertEquals(64, h.length());
        assertEquals(h.toLowerCase(), h);
    }

    @Test
    void nullRefuse() {
        assertThrows(NullPointerException.class, () -> service.sha256Hex(null));
    }

    @Test
    void appelsConcurrentsDonnentLesMemesResultatsQueSequentiels() throws Exception {
        int n = 2000;
        List<String> attendus = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            attendus.add(service.sha256Hex("message-" + i));
        }

        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Future<String>> futurs = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                final int k = i;
                futurs.add(pool.submit(() -> service.sha256Hex("message-" + k)));
            }
            for (int i = 0; i < n; i++) {
                assertEquals(attendus.get(i), futurs.get(i).get(30, TimeUnit.SECONDS));
            }
        } finally {
            pool.shutdownNow();
        }
    }
}
