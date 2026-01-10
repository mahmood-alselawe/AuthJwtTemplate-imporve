package com.example.securitytemplate.security.token;

import com.example.securitytemplate.security.GlobalException.ApiException;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class RefreshRateLimitService {

    private static final int MAX_ATTEMPTS = 5;
    private static final Duration WINDOW = Duration.ofMinutes(10);

    private final RefreshRateLimitRepository repo;


    public void check(String refreshTokenHash) {

        LocalDateTime now = LocalDateTime.now();

        RefreshRateLimit limit = repo.findById(refreshTokenHash)
                .orElseGet(() ->
                        RefreshRateLimit.builder()
                                .refreshTokenHash(refreshTokenHash)
                                .attempts(0)
                                .windowStart(now)
                                .build()
                );

        if (Duration.between(limit.getWindowStart(), now).compareTo(WINDOW) > 0) {
            limit.setAttempts(0);
            limit.setWindowStart(now);
        }

        if (limit.getAttempts() >= MAX_ATTEMPTS) {
            throw new ApiException(429, "REFRESH_RATE_LIMIT", "Too many refresh attempts, try later");
        }

        limit.setAttempts(limit.getAttempts() + 1);
        repo.save(limit);
    }

    public void reset(String refreshTokenHash) {
        repo.deleteById(refreshTokenHash);
    }

}
