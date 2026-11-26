package com.abdullah.jwtImpl.controller;

import com.abdullah.jwtImpl.dto.response.ResponseDto;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.Map;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/v1")
@Tag(name = "RBAC Demo & Verification", description = "Endpoints demonstrating Role-Based Access Control with @PreAuthorize and requestMatchers")
public class RoleDemoController {

    private Map<String, Object> buildUserContextResponse(String message) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        Map<String, Object> responseData = new HashMap<>();
        responseData.put("message", message);
        if (auth != null) {
            responseData.put("username", auth.getName());
            responseData.put("authorities", auth.getAuthorities().stream()
                    .map(GrantedAuthority::getAuthority)
                    .collect(Collectors.toList()));
        }
        return responseData;
    }

    // --- URL Pattern Protected Endpoints (Configured in SecurityConfig requestMatchers & @PreAuthorize) ---

    @GetMapping("/admin/dashboard")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Admin Dashboard", description = "Accessible only by users with ADMIN role", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> adminDashboard() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Admin access granted")
                        .data(buildUserContextResponse("Welcome to the Admin Dashboard"))
                        .build()
        );
    }

    @GetMapping({"/manager/dashboard", "/manger/dashboard"})
    @PreAuthorize("hasAnyRole('MANAGER', 'MANGER', 'ADMIN')")
    @Operation(summary = "Manager Dashboard", description = "Accessible by MANAGER and ADMIN roles", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> managerDashboard() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Manager access granted")
                        .data(buildUserContextResponse("Welcome to the Manager Dashboard"))
                        .build()
        );
    }

    @GetMapping("/employee/dashboard")
    @PreAuthorize("hasAnyRole('EMPLOYEE', 'MANAGER', 'MANGER', 'ADMIN')")
    @Operation(summary = "Employee Dashboard", description = "Accessible by EMPLOYEE, MANAGER, and ADMIN roles", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> employeeDashboard() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Employee access granted")
                        .data(buildUserContextResponse("Welcome to the Employee Dashboard"))
                        .build()
        );
    }

    // --- Method-Level (@PreAuthorize) Protected Endpoints under /demo ---

    @GetMapping("/demo/public")
    @Operation(summary = "Public Demo", description = "Accessible by anyone without authentication")
    public ResponseEntity<ResponseDto<String>> publicEndpoint() {
        return ResponseEntity.ok(
                ResponseDto.<String>builder()
                        .status(HttpStatus.OK.value())
                        .message("Public content")
                        .data("This endpoint is publicly accessible without any credentials.")
                        .build()
        );
    }

    @GetMapping("/demo/authenticated")
    @PreAuthorize("isAuthenticated()")
    @Operation(summary = "Any Authenticated User", description = "Accessible by any authenticated user regardless of role", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> authenticatedEndpoint() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Authenticated user access granted")
                        .data(buildUserContextResponse("Access granted for authenticated user"))
                        .build()
        );
    }

    @GetMapping("/demo/admin-only")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Strictly Admin Only", description = "Method-level security: only ADMIN role allowed", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> adminOnly() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Strictly Admin content")
                        .data(buildUserContextResponse("Privileged Admin operation completed"))
                        .build()
        );
    }

    @GetMapping({"/demo/manager-only", "/demo/manger-only"})
    @PreAuthorize("hasAnyRole('MANAGER', 'MANGER')")
    @Operation(summary = "Strictly Manager Only", description = "Method-level security: only MANAGER role allowed", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> managerOnly() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Strictly Manager content")
                        .data(buildUserContextResponse("Privileged Manager operation completed"))
                        .build()
        );
    }

    @GetMapping("/demo/employee-only")
    @PreAuthorize("hasRole('EMPLOYEE')")
    @Operation(summary = "Strictly Employee Only", description = "Method-level security: only EMPLOYEE role allowed", security = @SecurityRequirement(name = "BearerAuth"))
    public ResponseEntity<ResponseDto<Map<String, Object>>> employeeOnly() {
        return ResponseEntity.ok(
                ResponseDto.<Map<String, Object>>builder()
                        .status(HttpStatus.OK.value())
                        .message("Strictly Employee content")
                        .data(buildUserContextResponse("Privileged Employee operation completed"))
                        .build()
        );
    }
}
