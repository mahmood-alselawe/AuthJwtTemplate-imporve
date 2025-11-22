package com.example.securitytemplate.security.auth.dto;

import lombok.Data;

import java.time.Instant;
import java.util.List;

@Data
public class AuthResponse {
    private String accessToken;
    private String refreshToken;
    private Instant accessTokenCreatedAt;
    private Instant accessTokenExpiresAt;
    private String username;
    private String role;
    private List<String> permissions;
    private boolean otpRequired;
}
