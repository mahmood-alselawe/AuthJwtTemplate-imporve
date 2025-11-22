package com.example.securitytemplate.security.user;

import java.util.Set;

public enum Role {
    ADMIN(Set.of(
            Permission.ESIM_READ,
            Permission.ESIM_BUY,
            Permission.MERCHANT_READ,
            Permission.MERCHANT_MANAGE
    )),
    MERCHANT(Set.of(
            Permission.ESIM_READ,
            Permission.ESIM_BUY
    )),
    USER(Set.of(
            Permission.ESIM_READ
    ));

    private final Set<Permission> permissions;

    Role(Set<Permission> permissions) {
        this.permissions = permissions;
    }

    public Set<Permission> getPermissions() {
        return permissions;
    }
}
