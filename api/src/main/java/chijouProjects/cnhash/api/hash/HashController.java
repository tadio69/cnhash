package chijouProjects.cnhash.api.hash;

import chijouProjects.cnhash.core.HashService;
import chijouProjects.cnhash.core.VerifService;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/hash")
public class HashController {

    private final HashService hashService;
    private final VerifService verifService;

    public HashController(HashService hashService, VerifService verifService) {
        this.hashService = hashService;
        this.verifService = verifService;
    }

    @PostMapping
    public HashResponse hash(@Valid @RequestBody HashRequest request) {
        return new HashResponse("SHA-256", hashService.sha256Hex(request.input()));
    }

    @PostMapping("/verify")
    public HashVerifyResponse verify(@Valid @RequestBody HashVerifyRequest request) {
        return new HashVerifyResponse(verifService.matches(request.input(), request.hash()));
    }
}
