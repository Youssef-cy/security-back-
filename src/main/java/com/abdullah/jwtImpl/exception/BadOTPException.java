package com.abdullah.jwtImpl.exception;

public class BadOTPException extends RuntimeException {
    public BadOTPException() {
        super("Invalid or expired OTP");
    }
}
