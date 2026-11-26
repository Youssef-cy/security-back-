package com.abdullah.jwtImpl.service;

import java.util.Map;

public interface JwtService {
    String generateAccessToken(Long sub, Map<String, Object> claims);
    String generateRefreshToken(Long sub, Map<String, Object> claims);
    String extractSubject(String token);
    Map<String, Object> extractClaims(String token);
    boolean isTokenValid(String token);
    String extractRole(String token);
}
