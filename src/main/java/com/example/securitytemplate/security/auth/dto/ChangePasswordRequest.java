package com.example.securitytemplate.security.auth.dto;


import lombok.*;

@Data
@Getter
@Setter
@Builder
@AllArgsConstructor
@NoArgsConstructor
public class ChangePasswordRequest {
    private String username;
    private String newPassword;
    private String confirmPassword;


}
