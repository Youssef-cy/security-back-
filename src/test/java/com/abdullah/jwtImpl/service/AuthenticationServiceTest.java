package com.abdullah.jwtImpl.service;

import com.abdullah.jwtImpl.dto.response.TokenResponse;
import com.abdullah.jwtImpl.entity.Role;
import com.abdullah.jwtImpl.entity.RoleEntity;
import com.abdullah.jwtImpl.entity.User;
import com.abdullah.jwtImpl.repository.RoleRepository;
import com.abdullah.jwtImpl.repository.UserRepository;
import com.abdullah.jwtImpl.service.impl.AuthenticationServiceImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.cache.CacheManager;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthenticationServiceTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private RoleRepository roleRepository;

    @Mock
    private JwtService jwtService;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private CacheManager cacheManager;

    @Mock
    private RedisTemplate<String, Object> redisTemplate;

    @Mock
    private StringRedisTemplate stringRedisTemplate;

    @InjectMocks
    private AuthenticationServiceImpl authenticationService;

    @BeforeEach
    void setUp() {
    }

    @Test
    @DisplayName("SignUp with explicit role saves user with specified role")
    void testSignUpWithExplicitRole() {
        String email = "manager@company.com";
        String password = "securePassword123";
        String name = "Manager Name";
        Role role = Role.MANAGER;
        RoleEntity roleEntity = RoleEntity.builder().id(1L).roleName(role).build();

        when(userRepository.existsByEmail(email)).thenReturn(false);
        when(userRepository.existsByName(name)).thenReturn(false);
        when(roleRepository.findByRoleName(role)).thenReturn(Optional.of(roleEntity));
        when(passwordEncoder.encode(password)).thenReturn("encodedPassword");

        User savedUser = User.builder()
                .id(10L)
                .email(email)
                .name(name)
                .password("encodedPassword")
                .role(roleEntity)
                .build();
        when(userRepository.save(any(User.class))).thenReturn(savedUser);
        when(jwtService.generateAccessToken(eq(10L), anyMap())).thenReturn("access_token");
        when(jwtService.generateRefreshToken(eq(10L), anyMap())).thenReturn("refresh_token");

        TokenResponse response = authenticationService.signUp(email, password, name, role);

        assertNotNull(response);
        assertEquals("access_token", response.getAccessToken());
        assertEquals("refresh_token", response.getRefreshToken());

        ArgumentCaptor<User> userCaptor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(userCaptor.capture());
        assertNotNull(userCaptor.getValue().getRole());
        assertEquals(Role.MANAGER, userCaptor.getValue().getRole().getRoleName());
    }

    @Test
    @DisplayName("SignUp with default role defaults to EMPLOYEE")
    void testSignUpWithDefaultRole() {
        String email = "employee@company.com";
        String password = "securePassword123";
        String name = "Employee Name";
        RoleEntity employeeRoleEntity = RoleEntity.builder().id(2L).roleName(Role.EMPLOYEE).build();

        when(userRepository.existsByEmail(email)).thenReturn(false);
        when(userRepository.existsByName(name)).thenReturn(false);
        when(roleRepository.findByRoleName(Role.EMPLOYEE)).thenReturn(Optional.of(employeeRoleEntity));
        when(passwordEncoder.encode(password)).thenReturn("encodedPassword");

        User savedUser = User.builder()
                .id(20L)
                .email(email)
                .name(name)
                .password("encodedPassword")
                .role(employeeRoleEntity)
                .build();
        when(userRepository.save(any(User.class))).thenReturn(savedUser);
        when(jwtService.generateAccessToken(eq(20L), anyMap())).thenReturn("access_token");
        when(jwtService.generateRefreshToken(eq(20L), anyMap())).thenReturn("refresh_token");

        TokenResponse response = authenticationService.signUp(email, password, name);

        assertNotNull(response);
        ArgumentCaptor<User> userCaptor = ArgumentCaptor.forClass(User.class);
        verify(userRepository).save(userCaptor.capture());
        assertNotNull(userCaptor.getValue().getRole());
        assertEquals(Role.EMPLOYEE, userCaptor.getValue().getRole().getRoleName());
    }

    @Test
    @DisplayName("Login passes user role into JWT claims")
    void testLoginPassesRoleIntoClaims() {
        String email = "admin@company.com";
        String password = "adminPassword123";
        RoleEntity adminRoleEntity = RoleEntity.builder().id(1L).roleName(Role.ADMIN).build();

        User user = User.builder()
                .id(1L)
                .email(email)
                .name("Admin")
                .password("encodedPassword")
                .role(adminRoleEntity)
                .build();

        when(userRepository.findByEmail(email)).thenReturn(Optional.of(user));
        when(passwordEncoder.matches(password, "encodedPassword")).thenReturn(true);

        when(jwtService.generateAccessToken(eq(1L), anyMap())).thenAnswer(invocation -> {
            Map<String, Object> claims = invocation.getArgument(1);
            assertEquals("ADMIN", claims.get("role"));
            assertEquals(email, claims.get("email"));
            return "admin_jwt_token";
        });
        when(jwtService.generateRefreshToken(eq(1L), anyMap())).thenReturn("admin_refresh_token");

        TokenResponse response = authenticationService.login(email, password);

        assertNotNull(response);
        assertEquals("admin_jwt_token", response.getAccessToken());
        verify(jwtService).generateAccessToken(eq(1L), argThat(claims -> "ADMIN".equals(claims.get("role"))));
    }
}
