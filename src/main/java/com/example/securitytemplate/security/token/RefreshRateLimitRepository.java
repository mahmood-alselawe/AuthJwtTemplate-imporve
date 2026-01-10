package com.example.securitytemplate.security.token;

import org.springframework.data.jpa.repository.JpaRepository;

public interface RefreshRateLimitRepository extends JpaRepository<RefreshRateLimit, String> {
}
