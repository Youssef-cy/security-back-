package com.abdullah.jwtImpl.exception;

import lombok.Getter;

@Getter
public class UserNotFoundException extends RuntimeException {
    private final String email;

    public UserNotFoundException(String email) {
        super("User not found: " + email);
        this.email = email;
    }
}
