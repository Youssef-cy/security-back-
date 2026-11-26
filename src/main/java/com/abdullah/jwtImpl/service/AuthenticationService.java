package com.abdullah.jwtImpl.service;

import com.abdullah.jwtImpl.dto.response.TokenResponse;
import com.abdullah.jwtImpl.entity.Role;
import com.abdullah.jwtImpl.entity.RoleEntity;
import com.abdullah.jwtImpl.entity.User;

public interface AuthenticationService {

    TokenResponse login(String email, String password);
    TokenResponse signUp(String email, String password, String name);
    TokenResponse signUp(String email, String password, String name, Role role);
    TokenResponse signUp(String email, String password, String name, RoleEntity role);
    User getUserDetails();
    TokenResponse refreshToken(String refreshToken);
    String generateOTP(String email);
    TokenResponse loginWithOTP(String email, String OTP);
}
