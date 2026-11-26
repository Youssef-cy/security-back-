package com.abdullah.jwtImpl.service;

import com.abdullah.jwtImpl.entity.Role;
import com.abdullah.jwtImpl.service.impl.JwtServiceImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class JwtServiceTest {

    private JwtServiceImpl jwtService;
    private final String secretKey = "X+P27+9+/8q+KVWLW64j4+//6kDz+/xL+9WWtjlKW7R";
    private final String issuer = "backend-service";

    @BeforeEach
    void setUp() {
        jwtService = new JwtServiceImpl();
        ReflectionTestUtils.setField(jwtService, "jwtSecret", secretKey);
        ReflectionTestUtils.setField(jwtService, "issuer", issuer);
    }

    @Test
    void testGenerateAndValidateAccessTokenWithRole() {
        Long userId = 100L;
        Map<String, Object> claims = new HashMap<>();
        claims.put("role", Role.ADMIN.name());
        claims.put("email", "admin@school.com");
        claims.put("name", "Admin User");

        String token = jwtService.generateAccessToken(userId, claims);

        assertNotNull(token);
        assertTrue(jwtService.isTokenValid(token));
        assertEquals("100", jwtService.extractSubject(token));

        String extractedRole = jwtService.extractRole(token);
        assertEquals("ADMIN", extractedRole);

        Map<String, Object> extractedClaims = jwtService.extractClaims(token);
        assertNotNull(extractedClaims);
        assertEquals("admin@school.com", extractedClaims.get("email"));
        assertEquals("Admin User", extractedClaims.get("name"));
    }

    @Test
    void testExtractRoleFromDifferentRoles() {
        for (Role role : Role.values()) {
            Map<String, Object> claims = new HashMap<>();
            claims.put("role", role.name());

            String token = jwtService.generateAccessToken(1L, claims);
            assertEquals(role.name(), jwtService.extractRole(token));
        }
    }

    @Test
    void testInvalidTokenReturnsFalse() {
        assertFalse(jwtService.isTokenValid("invalid.token.string"));
        assertNull(jwtService.extractSubject("invalid.token.string"));
        assertNull(jwtService.extractRole("invalid.token.string"));
    }
}
