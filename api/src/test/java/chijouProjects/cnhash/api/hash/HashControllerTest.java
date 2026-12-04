package chijouProjects.cnhash.api.hash;

import chijouProjects.cnhash.core.HashService;
import chijouProjects.cnhash.core.VerifService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

public class HashControllerTest {

    private static final String ABC =
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        HashService hashService = new HashService();
        mvc = MockMvcBuilders
                .standaloneSetup(new HashController(hashService, new VerifService(hashService)))
                .setControllerAdvice(new ApiExceptionHandler())
                .build();
    }

    @Test
    void hashRetourneLeSha256() throws Exception {
        mvc.perform(post("/api/v1/hash").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"input\":\"abc\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.algorithm").value("SHA-256"))
                .andExpect(jsonPath("$.hash").value(ABC));
    }

    @Test
    void hashSansInputEstRefuse() throws Exception {
        mvc.perform(post("/api/v1/hash").contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void verifyAccepteLeBonHash() throws Exception {
        mvc.perform(post("/api/v1/hash/verify").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"input\":\"abc\",\"hash\":\"" + ABC + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.match").value(true));
    }

    @Test
    void verifyRefuseUnMauvaisHash() throws Exception {
        mvc.perform(post("/api/v1/hash/verify").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"input\":\"abd\",\"hash\":\"" + ABC + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.match").value(false));
    }

    @Test
    void verifyAvecFormatInvalideRetourne400() throws Exception {
        mvc.perform(post("/api/v1/hash/verify").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"input\":\"abc\",\"hash\":\"1234\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").exists());
    }
}
