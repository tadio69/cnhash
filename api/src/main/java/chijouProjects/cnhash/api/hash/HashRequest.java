package chijouProjects.cnhash.api.hash;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record HashRequest (@NotNull @Size(max = 100_000) String input){

}
