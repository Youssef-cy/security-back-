package com.abdullah.jwtImpl.config;

import com.abdullah.jwtImpl.entity.Role;
import com.abdullah.jwtImpl.entity.RoleEntity;
import com.abdullah.jwtImpl.repository.RoleRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
@Slf4j
public class DataInitializer implements CommandLineRunner {

    private final RoleRepository roleRepository;

    @Override
    public void run(String... args) {
        for (Role role : Role.values()) {
            if (roleRepository.findByRoleName(role).isEmpty()) {
                roleRepository.save(RoleEntity.builder().roleName(role).build());
                log.info("Initialized role in database: {}", role);
            }
        }
    }
}
