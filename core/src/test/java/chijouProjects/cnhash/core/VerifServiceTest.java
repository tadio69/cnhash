package chijouProjects.cnhash.core;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

public class VerifServiceTest {

    private static final String ABC =
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    private final VerifService service = new VerifService(new HashService());

    @Test
    void hashCorrectEstAccepte() {
        assertTrue(service.matches("abc", ABC));
    }

    @Test
    void majusculesEtEspacesSontAcceptes() {
        assertTrue(service.matches("abc", "  " + ABC.toUpperCase() + " "));
    }

    @Test
    void autreMessageEstRefuse() {
        assertFalse(service.matches("abd", ABC));
    }

    @Test
    void formatInvalideLeveUneException() {
        assertThrows(IllegalArgumentException.class, () -> service.matches("abc", "1234"));
        assertThrows(IllegalArgumentException.class, () -> service.matches("abc", "z".repeat(64)));
    }

    @Test
    void nullRefuse() {
        assertThrows(NullPointerException.class, () -> service.matches(null, ABC));
        assertThrows(NullPointerException.class, () -> service.matches("abc", null));
    }
}
