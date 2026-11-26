package com.abdullah.jwtImpl.security;

import com.abdullah.jwtImpl.entity.User;
import com.abdullah.jwtImpl.exception.UserNotFoundException;
import com.abdullah.jwtImpl.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    @Override
    public UserDetails loadUserByUsername(String identifier) throws UsernameNotFoundException {
        try {
            Long id = Long.parseLong(identifier);
            return userRepository.findById(id)
                    .map(CustomUserDetails::new)
                    .orElseGet(() -> userRepository.findByEmail(identifier)
                            .map(CustomUserDetails::new)
                            .orElseThrow(() -> new UserNotFoundException(identifier)));
        } catch (NumberFormatException e) {
            return userRepository.findByEmail(identifier)
                    .map(CustomUserDetails::new)
                    .orElseThrow(() -> new UserNotFoundException(identifier));
        }
    }
}
