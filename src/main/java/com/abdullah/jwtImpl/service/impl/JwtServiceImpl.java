package com.abdullah.jwtImpl.service.impl;

import java.util.Date;
import java.util.Map;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.cache.annotation.CachePut;
import org.springframework.stereotype.Service;

import com.abdullah.jwtImpl.service.JwtService;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;

@Service
public class JwtServiceImpl implements JwtService {

    @Value("${jwt.secret}")
    private String jwtSecret;

    @Value("${jwt.issuer}")
    private String issuer;

    @Override
    public String generateAccessToken(Long sub, Map<String, Object> claims) {
        return Jwts.builder()
                .claims(claims)
                .subject(sub.toString())
                .issuedAt(new Date(System.currentTimeMillis()))
                .expiration(new Date(System.currentTimeMillis() + 5 * 60 * 1000))
                .signWith(getSigningKey(this.jwtSecret))
                .issuer(issuer)
                .compact();
    }

    @CachePut(value = "refresh_key", key = "#sub")
    @Override
    public String generateRefreshToken(Long sub, Map<String, Object> claims) {
        return Jwts.builder()
                .claims(claims)
                .subject(sub.toString())
                .issuedAt(new Date(System.currentTimeMillis()))
                .expiration(new Date(System.currentTimeMillis() + 7 * 24 * 60 * 60 * 1000))
                .signWith(getSigningKey(this.jwtSecret))
                .issuer(issuer)
                .compact();
    }

    private SecretKey getSigningKey(String jwtSecret) {
        byte[] bytes = Decoders.BASE64.decode(jwtSecret);
        return Keys.hmacShaKeyFor(bytes);
    }

    @Override
    public String extractSubject(String token) {
        if (!isTokenValid(token)) return null;
        try {
            return Jwts.parser().verifyWith(getSigningKey(this.jwtSecret)).build().parseSignedClaims(token).getPayload().getSubject();
        } catch (Exception e) {
            return null;
        }
    }

    @Override
    public Map<String, Object> extractClaims(String token) {
        if (!isTokenValid(token)) return null;
        try {
            return Jwts
                    .parser()
                    .verifyWith(getSigningKey(this.jwtSecret))
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();
        } catch (Exception e) {
            return null;
        }
    }

    @Override
    public String extractRole(String token) {
        Map<String, Object> claims = extractClaims(token);
        if (claims != null && claims.get("role") != null) {
            return claims.get("role").toString();
        }
        return null;
    }

    @Override
    public boolean isTokenValid(String token) {
        try {
            JwtParser parser = Jwts
                    .parser()
                    .verifyWith(getSigningKey(this.jwtSecret))
                    .build();
            Claims claimsJws = parser.parseSignedClaims(token).getPayload();
            return claimsJws.getExpiration().after(new Date(System.currentTimeMillis())) && claimsJws.getIssuer().equals(issuer);
        } catch (Exception e) {
            return false;
        }
    }
}
