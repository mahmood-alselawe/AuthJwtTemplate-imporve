package com.example.securitytemplate.security.token;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

@Entity
@Table(name = "refresh_rate_limits")
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class RefreshRateLimit {

    @Id
    private String refreshTokenHash; // بدل refreshToken

    private int attempts;

    private LocalDateTime windowStart;


}
