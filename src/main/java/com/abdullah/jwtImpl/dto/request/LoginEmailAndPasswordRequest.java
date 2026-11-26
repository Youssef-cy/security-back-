package com.abdullah.jwtImpl.dto.request;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class LoginEmailAndPasswordRequest {

    @NotNull(message = "Email is required")
    @NotBlank(message = "Email is required")
    @Email(message = "Please enter a valid email address.")
    private String email;

    @NotNull(message = "Password is required")
    @NotBlank(message = "Password is required")
    @Size(min = 6,max = 256, message = "Password should be at least 6 characters")
    private String password;

}
