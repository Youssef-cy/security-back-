package com.abdullah.jwtImpl.service.impl;

import com.abdullah.jwtImpl.config.CachingConfig;
import com.abdullah.jwtImpl.dto.response.TokenResponse;
import com.abdullah.jwtImpl.entity.Role;
import com.abdullah.jwtImpl.entity.RoleEntity;
import com.abdullah.jwtImpl.entity.User;
import com.abdullah.jwtImpl.exception.*;
import com.abdullah.jwtImpl.repository.RoleRepository;
import com.abdullah.jwtImpl.repository.UserRepository;
import com.abdullah.jwtImpl.security.CustomUserDetails;
import com.abdullah.jwtImpl.service.AuthenticationService;
import com.abdullah.jwtImpl.service.JwtService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cache.Cache;
import org.springframework.cache.Cache.ValueWrapper;
import org.springframework.cache.CacheManager;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@RequiredArgsConstructor
@Service
@Slf4j
public class AuthenticationServiceImpl implements AuthenticationService {
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final JwtService jwtService;
    private final PasswordEncoder passwordEncoder;
    private final CacheManager cacheManager;
    private final SecureRandom secureRandom = new SecureRandom();
    private final RedisTemplate<String, Object> redisTemplate;
    private final StringRedisTemplate stringRedisTemplate;

    @Value("${jwt.refresh_token_value}")
    private String refreshTokenKey;

    private Map<String, Object> createUserClaims(User user) {
        Map<String, Object> claims = new HashMap<>();
        String roleStr = (user.getRole() != null && user.getRole().getRoleName() != null)
                ? user.getRole().getRoleName().name()
                : Role.EMPLOYEE.name();
        claims.put("role", roleStr);
        claims.put("email", user.getEmail());
        claims.put("name", user.getName());
        return claims;
    }

    @Override
    public TokenResponse login(String email, String password) {
        User user = userRepository.findByEmail(email).orElseThrow(() -> new UserNotFoundException(email));
        if (!passwordEncoder.matches(password, user.getPassword())) {
            throw new BadCredentialsException("Invalid username or password");
        }

        Map<String, Object> claims = createUserClaims(user);

        return TokenResponse.builder()
                .accessToken(jwtService.generateAccessToken(user.getId(), claims))
                .refreshToken(jwtService.generateRefreshToken(user.getId(), claims))
                .build();
    }

    @Override
    public TokenResponse signUp(String email, String password, String name) {
        return signUp(email, password, name, Role.EMPLOYEE);
    }

    @Override
    public TokenResponse signUp(String email, String password, String name, Role role) {
        RoleEntity roleEntity = roleRepository.findByRoleName(role)
                .orElseGet(() -> roleRepository.save(RoleEntity.builder().roleName(role).build()));
        return signUp(email, password, name, roleEntity);
    }

    @Override
    public TokenResponse signUp(String email, String password, String name, RoleEntity role) {

        if (userRepository.existsByEmail(email)) {
            throw new UserAlreadyExistsException("User with email " + email + " already exists");
        }

        if (userRepository.existsByName(name)) {
            throw new UserAlreadyExistsException("User with username " + name + " already exists");
        }

        RoleEntity roleEntity = role;
        if (roleEntity == null) {
            roleEntity = roleRepository.findByRoleName(Role.EMPLOYEE)
                    .orElseGet(() -> roleRepository.save(RoleEntity.builder().roleName(Role.EMPLOYEE).build()));
        } else if (roleEntity.getId() == null && roleEntity.getRoleName() != null) {
            RoleEntity existing = roleRepository.findByRoleName(roleEntity.getRoleName()).orElse(null);
            roleEntity = existing != null ? existing : roleRepository.save(roleEntity);
        }

        User user = User.builder()
                .name(name)
                .email(email)
                .password(passwordEncoder.encode(password))
                .role(roleEntity)
                .build();
        User savedUser = userRepository.save(user);

        Map<String, Object> claims = createUserClaims(savedUser);

        return TokenResponse.builder()
                .accessToken(jwtService.generateAccessToken(savedUser.getId(), claims))
                .refreshToken(jwtService.generateRefreshToken(savedUser.getId(), claims))
                .build();
    }

    @Override
    @PreAuthorize("isAuthenticated()")
    public User getUserDetails() {
        Object principal = SecurityContextHolder.getContext().getAuthentication().getPrincipal();
        if (principal instanceof CustomUserDetails userDetails) {
            return userDetails.getUser();
        }
        throw new AccessDeniedException("Access denied please login and try again");
    }

    @Override
    public TokenResponse refreshToken(String refreshToken) {
        if (refreshToken == null){
            throw new RefreshTokenInvalidException("Invalid or expired refresh token please login again.");
        }
        User user = getUserFromToken(refreshToken);
        Cache cache = cacheManager.getCache(refreshTokenKey);

        if (cache != null) {
            ValueWrapper cachedRefreshToken = cache.get(user.getId());

            if (cachedRefreshToken == null || !refreshToken.equals(cachedRefreshToken.get())) {
                cache.evict(user.getId());
                throw new RefreshTokenInvalidException("Invalid or expired refresh token please login again.");
            }

            cache.evict(user.getId());
        }

        Map<String, Object> claims = createUserClaims(user);

        String newRefreshToken = jwtService.generateRefreshToken(user.getId(), claims);
        String newAccessToken = jwtService.generateAccessToken(user.getId(), claims);

        if (cache != null) {
            cache.put(user.getId(), newRefreshToken);
        }

        return TokenResponse.builder()
                .refreshToken(newRefreshToken)
                .accessToken(newAccessToken)
                .build();
    }

    @Override
    public String generateOTP(String email) {
        final String OTPKey = "OTP::" + email;
        if (!userRepository.existsByEmail(email)) {
            throw new UserNotFoundException("User with email " + email + " is not found");
        }

        String token = generateOtp(5);
        redisTemplate.opsForValue().set(OTPKey, token);
        return token;
    }

    @Override
    public TokenResponse loginWithOTP(String email, String OTP){
        boolean isValid = validateOTP(email, OTP);

        User user = userRepository.findByEmail(email).orElseThrow(() -> new UserNotFoundException(email));

        if (!isValid) throw new BadOTPException();

        Map<String, Object> claims = createUserClaims(user);

        String refreshToken = jwtService.generateRefreshToken(user.getId(), claims);
        String accessToken = jwtService.generateAccessToken(user.getId(), claims);

        return TokenResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .build();
    }

    private boolean validateOTP(String email, String OTP) {
        final String retryKey = "number_of_try:" + email;
        final String OTPKey = "OTP::" + email;

        Long numberOfTry = stringRedisTemplate.opsForValue().increment(retryKey);

        if (numberOfTry == null) {
            throw new RuntimeException();
        }

        if (numberOfTry == 1L) {
            stringRedisTemplate.expire(retryKey, CachingConfig.RETRY_TTL);
        }

        if (numberOfTry > 5) {
            throw new TooManyRequestsException();
        }

        String cachedOTP = stringRedisTemplate.opsForValue().get(OTPKey);
        if (cachedOTP == null) {
            return false;
        }

        log.info("User {} otp: {}", email, cachedOTP);
        boolean isValid = cachedOTP.equals(OTP);
        if (!isValid) {
            return false;
        }
        stringRedisTemplate.delete(List.of(retryKey, OTPKey));
        return true;
    }

    private String generateOtp(int length) {
        StringBuilder otp = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            int digit = secureRandom.nextInt(10);
            otp.append(digit);
        }

        return otp.toString();
    }

    private User getUserFromToken(String token) {
        String stringUserId = jwtService.extractSubject(token);
        if (stringUserId == null) {
            throw new RefreshTokenInvalidException("Invalid token format.");
        }
        Long id = Long.valueOf(Long.parseLong(stringUserId));

        return userRepository.findById(id).orElseThrow(() -> new UserNotFoundException("User with id " + id + " is not found"));
    }
}
