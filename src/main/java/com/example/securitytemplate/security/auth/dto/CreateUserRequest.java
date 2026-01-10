package com.example.securitytemplate.security.auth.dto;

import com.example.securitytemplate.security.otp.OtpChannel;
import com.example.securitytemplate.security.user.Role;
import lombok.Data;


@Data
public class CreateUserRequest {

    private String username;
    private String email;
    private String password;
    private Role role;
    private OtpChannel otpChannel;

}
