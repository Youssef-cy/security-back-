package com.abdullah.jwtImpl.dto.request;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@AllArgsConstructor
@NoArgsConstructor
@Data
public class LoginOTPRequest {

    @NotNull(message = "Email is required")
    @NotBlank(message = "Email is required")
    @Email(message = "Please enter a valid email address.")
    private String email;
}
