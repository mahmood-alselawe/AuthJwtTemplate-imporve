package com.example.securitytemplate.security.auth.dto;

import lombok.Data;

@Data
public class OtpVerifyRequest {
    private String username;
    private String code;
}
