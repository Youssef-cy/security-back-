package com.abdullah.jwtImpl.security;

import com.abdullah.jwtImpl.entity.Role;
import com.abdullah.jwtImpl.entity.RoleEntity;
import com.abdullah.jwtImpl.entity.User;
import com.abdullah.jwtImpl.repository.UserRepository;
import com.abdullah.jwtImpl.service.JwtService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.cache.CacheManager;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.data.redis.connection.ReactiveRedisConnectionFactory;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@Import(RbacAuthorizationTest.MockRedisConfig.class)
public class RbacAuthorizationTest {

    @TestConfiguration
    static class MockRedisConfig {
        @Bean
        @Primary
        public RedisConnectionFactory redisConnectionFactory() {
            return mock(RedisConnectionFactory.class, withSettings().extraInterfaces(ReactiveRedisConnectionFactory.class));
        }

        @Bean
        @Primary
        public CacheManager cacheManager() {
            return mock(CacheManager.class);
        }
    }

    @Autowired
    private WebApplicationContext context;

    private MockMvc mockMvc;

    @Autowired
    private JwtService jwtService;

    @MockitoBean
    private UserRepository userRepository;

    @MockitoBean
    private RedisTemplate<String, Object> redisTemplate;

    @MockitoBean
    private StringRedisTemplate stringRedisTemplate;

    private String adminToken;
    private String managerToken;
    private String employeeToken;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
                .webAppContextSetup(context)
                .apply(springSecurity())
                .build();

        RoleEntity adminRole = RoleEntity.builder().id(1L).roleName(Role.ADMIN).build();
        RoleEntity managerRole = RoleEntity.builder().id(2L).roleName(Role.MANAGER).build();
        RoleEntity employeeRole = RoleEntity.builder().id(3L).roleName(Role.EMPLOYEE).build();

        User adminUser = User.builder().id(1L).name("admin").email("admin@test.com").password("pwd").role(adminRole).build();
        User managerUser = User.builder().id(2L).name("manager").email("manager@test.com").password("pwd").role(managerRole).build();
        User employeeUser = User.builder().id(3L).name("employee").email("employee@test.com").password("pwd").role(employeeRole).build();

        when(userRepository.findById(1L)).thenReturn(Optional.of(adminUser));
        when(userRepository.findById(2L)).thenReturn(Optional.of(managerUser));
        when(userRepository.findById(3L)).thenReturn(Optional.of(employeeUser));

        when(userRepository.findByEmail("admin@test.com")).thenReturn(Optional.of(adminUser));
        when(userRepository.findByEmail("manager@test.com")).thenReturn(Optional.of(managerUser));
        when(userRepository.findByEmail("employee@test.com")).thenReturn(Optional.of(employeeUser));

        Map<String, Object> adminClaims = new HashMap<>();
        adminClaims.put("role", Role.ADMIN.name());
        adminToken = jwtService.generateAccessToken(1L, adminClaims);

        Map<String, Object> managerClaims = new HashMap<>();
        managerClaims.put("role", Role.MANAGER.name());
        managerToken = jwtService.generateAccessToken(2L, managerClaims);

        Map<String, Object> employeeClaims = new HashMap<>();
        employeeClaims.put("role", Role.EMPLOYEE.name());
        employeeToken = jwtService.generateAccessToken(3L, employeeClaims);
    }

    @Test
    @DisplayName("Public endpoint should return 200 without token")
    void testPublicEndpointAccessibleWithoutToken() throws Exception {
        mockMvc.perform(get("/api/v1/demo/public"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value(200));
    }

    @Test
    @DisplayName("Swagger and OpenAPI endpoints should be publicly accessible")
    void testSwaggerEndpointsAccessibleWithoutToken() throws Exception {
        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("Unauthenticated request to protected endpoint should return 401 Unauthorized")
    void testUnauthenticatedReturns401() throws Exception {
        mockMvc.perform(get("/api/v1/admin/dashboard"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.errorCode").value("UNAUTHORIZED"));
    }

    @Test
    @DisplayName("ADMIN role can access Admin Dashboard (200 OK)")
    void testAdminCanAccessAdminDashboard() throws Exception {
        mockMvc.perform(get("/api/v1/admin/dashboard")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Admin access granted"));
    }

    @Test
    @DisplayName("EMPLOYEE role attempting Admin Dashboard returns 403 Forbidden")
    void testEmployeeAccessingAdminDashboardReturns403() throws Exception {
        mockMvc.perform(get("/api/v1/admin/dashboard")
                        .header("Authorization", "Bearer " + employeeToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403))
                .andExpect(jsonPath("$.errorCode").value("FORBIDDEN"));
    }

    @Test
    @DisplayName("MANAGER role can access Manager Dashboard (200 OK)")
    void testManagerCanAccessManagerDashboard() throws Exception {
        mockMvc.perform(get("/api/v1/manager/dashboard")
                        .header("Authorization", "Bearer " + managerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Manager access granted"));
    }

    @Test
    @DisplayName("MANAGER role attempting Admin Dashboard returns 403 Forbidden")
    void testManagerAccessingAdminDashboardReturns403() throws Exception {
        mockMvc.perform(get("/api/v1/admin/dashboard")
                        .header("Authorization", "Bearer " + managerToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403));
    }

    @Test
    @DisplayName("EMPLOYEE role can access Employee Dashboard (200 OK)")
    void testEmployeeCanAccessEmployeeDashboard() throws Exception {
        mockMvc.perform(get("/api/v1/employee/dashboard")
                        .header("Authorization", "Bearer " + employeeToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Employee access granted"));
    }

    @Test
    @DisplayName("EMPLOYEE role attempting Manager Dashboard returns 403 Forbidden")
    void testEmployeeAccessingManagerDashboardReturns403() throws Exception {
        mockMvc.perform(get("/api/v1/manager/dashboard")
                        .header("Authorization", "Bearer " + employeeToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403));
    }

    @Test
    @DisplayName("@PreAuthorize: Any authenticated user can access /api/v1/demo/authenticated")
    void testAnyAuthenticatedUserCanAccessAuthenticatedDemo() throws Exception {
        mockMvc.perform(get("/api/v1/demo/authenticated")
                        .header("Authorization", "Bearer " + employeeToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value(200));
    }

    @Test
    @DisplayName("@PreAuthorize: Admin Only method blocks non-admin with 403 Forbidden")
    void testPreAuthorizeAdminOnlyBlocksNonAdmin() throws Exception {
        mockMvc.perform(get("/api/v1/demo/admin-only")
                        .header("Authorization", "Bearer " + employeeToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403));

        mockMvc.perform(get("/api/v1/demo/admin-only")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());
    }

    @Test
    @DisplayName("@PreAuthorize: Manager Only method blocks non-manager with 403 Forbidden")
    void testPreAuthorizeManagerOnlyBlocksNonManager() throws Exception {
        mockMvc.perform(get("/api/v1/demo/manager-only")
                        .header("Authorization", "Bearer " + employeeToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403));

        mockMvc.perform(get("/api/v1/demo/manager-only")
                        .header("Authorization", "Bearer " + managerToken))
                .andExpect(status().isOk());
    }
}
