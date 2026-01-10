package com.example.securitytemplate.security.token;

import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;
@Entity
@Table(name = "login_rate_limit")
@Getter @Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class LoginRateLimit {


    @Id
    @Column(name = "rate_limit_key", nullable = false)
    private String rateLimitKey; // username|ip

    @Column(nullable = false)
    private int attempts;

    @Column(nullable = false)
    private LocalDateTime windowStart;

    @Column(nullable = false)
    private LocalDateTime lastAttemptAt;

}
