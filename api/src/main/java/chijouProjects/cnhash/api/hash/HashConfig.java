package chijouProjects.cnhash.api.hash;

import chijouProjects.cnhash.core.HashService;
import chijouProjects.cnhash.core.VerifService;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class HashConfig {

    @Bean
    public HashService hashService() {
        return new HashService();
    }

    @Bean
    public VerifService verifService(HashService hashService) {
        return new VerifService(hashService);
    }
}
