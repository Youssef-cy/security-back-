package com.abdullah.jwtImpl.entity;

public enum Role {
    ADMIN,
    MANAGER,
    MANGER,
    EMPLOYEE;

    public String getAuthority() {
        return "ROLE_" + this.name();
    }
}
