package com.example.securitytemplate.security.otp;

import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;
@Entity
@Table(name = "otp_attempts")
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class OtpAttempt {

    @Id
    @Column(name = "otp_rate_limit_key", nullable = false)
    private String rateLimitKey; // username|type

    @Column(nullable = false)
    private int attempts;

    @Column(nullable = false)
    private LocalDateTime windowStart;

    @Column(nullable = false)
    private LocalDateTime lastAttemptAt;
}
