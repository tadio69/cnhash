package chijouProjects.cnhash.api.hash;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record HashVerifyRequest(@NotNull @Size(max = 100_000) String input,
                                @NotBlank String hash) {
}
