package com.abdullah.jwtImpl.controller;

import java.time.Duration;

import com.abdullah.jwtImpl.entity.Role;
import com.abdullah.jwtImpl.entity.User;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.jspecify.annotations.NonNull;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.abdullah.jwtImpl.dto.request.LoginEmailAndPasswordRequest;
import com.abdullah.jwtImpl.dto.request.LoginOTPRequest;
import com.abdullah.jwtImpl.dto.request.SignUpRequest;
import com.abdullah.jwtImpl.dto.request.ValidateOTPRequest;
import com.abdullah.jwtImpl.dto.response.AuthenticationResponse;
import com.abdullah.jwtImpl.dto.response.OTPResponse;
import com.abdullah.jwtImpl.dto.response.ResponseDto;
import com.abdullah.jwtImpl.dto.response.TokenResponse;
import com.abdullah.jwtImpl.service.AuthenticationService;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

@Slf4j
@RestController
@RequiredArgsConstructor
@RequestMapping("/api/v1/auth")
@Tag(name = "Authentication", description = "Endpoints for user registration, login, OTP login, and token refresh")
public class AuthenticationController {

    private final AuthenticationService authenticationService;

    @PostMapping("signup")
    @Operation(summary = "Register user", description = "Creates a new user account with role (ADMIN, MANAGER, EMPLOYEE). Defaults to EMPLOYEE if omitted.")
    public ResponseEntity<@NonNull ResponseDto<AuthenticationResponse>> signUp(
            @RequestBody @Valid SignUpRequest request
    ) {

        Role role = request.getRole() != null ? request.getRole() : Role.EMPLOYEE;
        TokenResponse tokenResponse = authenticationService
                .signUp(request.getEmail(),
                        request.getPassword(),
                        request.getName(),
                        role);

        AuthenticationResponse authResponse = AuthenticationResponse
                .builder()
                .accessToken(tokenResponse.getAccessToken())
                .build();

        ResponseCookie refreshTokenCookie = ResponseCookie.from("refresh_token", tokenResponse.getRefreshToken())
                .path("/api/v1/auth")
                .httpOnly(true)
                .maxAge(Duration.ofDays(7))
                .sameSite("Strict")
                .build();

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, refreshTokenCookie.toString())
                .body(
                        ResponseDto.<AuthenticationResponse>builder()
                                .message("User Authenticated Successfully")
                                .status(HttpStatus.OK.value())
                                .data(authResponse)
                                .build()
                );
    }

    @PostMapping("login")
    @Operation(summary = "Login with email & password", description = "Authenticates user and returns JWT access token along with HTTP-only refresh cookie")
    public ResponseEntity<@NonNull ResponseDto<AuthenticationResponse>> login(
            @RequestBody @Valid LoginEmailAndPasswordRequest request
    ) {
        TokenResponse tokens = authenticationService.login(request.getEmail(), request.getPassword());

        ResponseCookie responseCookie = ResponseCookie.from("refresh_token", tokens.getRefreshToken())
                .path("/api/v1/auth")
                .httpOnly(true)
                .maxAge(Duration.ofDays(7))
                .sameSite("Strict")
                .build();

        HttpStatus ok = HttpStatus.OK;

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, responseCookie.toString())
                .body(
                        ResponseDto.<AuthenticationResponse>builder()
                                .status(ok.value())
                                .message("User logged in successfully")
                                .data(AuthenticationResponse.builder().accessToken(tokens.getAccessToken()).build())
                                .build()
                );
    }

    @PostMapping("/otp/login")
    @Operation(summary = "Request OTP", description = "Generates and sends an OTP code for passwordless login")
    public ResponseEntity<@NonNull ResponseDto<OTPResponse>> loginWithOTP(
            @RequestBody @Valid LoginOTPRequest request
    ) {
        String otp = authenticationService.generateOTP(request.getEmail());

        log.info("OTP for user {} is: {}", request.getEmail(), otp);

        return ResponseEntity.ok(
                ResponseDto.<OTPResponse>builder()
                        .message("OTP is sent")
                        .status(HttpStatus.OK.value())
                        .data(
                                OTPResponse.builder()
                                        .message("OTP is sent")
                                        .expires(System.currentTimeMillis() + Duration.ofMinutes(2).toMillis())
                                        .build()
                        )
                        .build()
        );
    }

    @PostMapping("/otp/validate")
    @Operation(summary = "Validate OTP & Login", description = "Validates the OTP and returns JWT access token")
    public ResponseEntity<@NonNull ResponseDto<AuthenticationResponse>> validateOTP(@RequestBody @Valid ValidateOTPRequest request) {
        TokenResponse tokenResponse = authenticationService.loginWithOTP(request.getEmail(), request.getOTP());

        ResponseCookie responseCookie = ResponseCookie.from("refresh_token", tokenResponse.getRefreshToken())
                .path("/api/v1/auth")
                .httpOnly(true)
                .maxAge(Duration.ofDays(7))
                .sameSite("Strict")
                .build();

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, responseCookie.toString())
                .body(
                        ResponseDto.<AuthenticationResponse>builder()
                                .data(
                                        AuthenticationResponse.builder()
                                                .accessToken(tokenResponse.getAccessToken())
                                                .build()
                                )
                                .status(HttpStatus.OK.value())
                                .message("User logged in successfully")
                                .build()
                );
    }

    @PostMapping("/refresh")
    @Operation(summary = "Refresh JWT token", description = "Refreshes the JWT access token using the refresh_token cookie")
    public ResponseEntity<@NonNull ResponseDto<AuthenticationResponse>> refreshToken(@CookieValue(value = "refresh_token") String refreshToken) {
        TokenResponse tokens = authenticationService.refreshToken(refreshToken);

        ResponseCookie cookie = ResponseCookie.from("refresh_token", tokens.getRefreshToken())
                .httpOnly(true)
                .path("/api/v1/auth")
                .maxAge(Duration.ofDays(7))
                .sameSite("Strict")
                .build();

        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cookie.toString())
                .body(
                        ResponseDto.<AuthenticationResponse>builder()
                                .message("Token Refreshed Successfully")
                                .status(200)
                                .data(
                                        AuthenticationResponse.builder()
                                                .accessToken(tokens.getAccessToken())
                                                .build()
                                )
                                .build()
                );
    }

    @GetMapping("/me")
    @PreAuthorize("isAuthenticated()")
    @Operation(summary = "Get current authenticated user profile", description = "Returns details of the currently authenticated user", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<User>> getCurrentUser() {
        User user = authenticationService.getUserDetails();
        return ResponseEntity.ok(
                ResponseDto.<User>builder()
                        .status(HttpStatus.OK.value())
                        .message("Current user profile retrieved successfully")
                        .data(user)
                        .build()
        );
    }
}
