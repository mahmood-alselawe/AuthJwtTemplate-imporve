package com.example.securitytemplate.security.token;

import org.springframework.data.jpa.repository.JpaRepository;

public interface LoginRateLimitRepository extends JpaRepository<LoginRateLimit,String> {

}
