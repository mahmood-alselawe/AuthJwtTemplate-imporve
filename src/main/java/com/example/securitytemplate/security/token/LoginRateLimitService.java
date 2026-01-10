package com.example.securitytemplate.security.token;

import com.example.securitytemplate.security.GlobalException.ApiException;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class LoginRateLimitService {

    // عدّلهم حسب سياستك
    private static final int MAX_ATTEMPTS = 10;               // مثلاً 10
    private static final Duration WINDOW = Duration.ofMinutes(10); // خلال 10 دقائق

    private final LoginRateLimitRepository repo;

    /** استدعِها قبل authenticate */
    public void check(String username, String ip) {

        LocalDateTime now = LocalDateTime.now();
        String key = buildKey(username, ip);

        LoginRateLimit limit = repo.findById(key)
                .orElseGet(() -> LoginRateLimit.builder()
                        .rateLimitKey(key)
                        .attempts(0)
                        .windowStart(now)
                        .lastAttemptAt(now)
                        .build()
                );

        // reset window
        if (Duration.between(limit.getWindowStart(), now).compareTo(WINDOW) > 0) {
            limit.setAttempts(0);
            limit.setWindowStart(now);
        }

        // already blocked
        if (limit.getAttempts() >= MAX_ATTEMPTS) {
            throw new ApiException(
                    429,
                    "LOGIN_RATE_LIMIT",
                    "Too many login attempts. Try again later."
            );
        }

        // IMPORTANT: لا نزيد attempts هنا حتى لا نحسب محاولة ناجحة.
        // نزيدها فقط عند الفشل عبر onFailure().
        limit.setLastAttemptAt(now);
        repo.save(limit);
    }

    /** استدعِها إذا authenticate فشل */
    public void onFailure(String username, String ip) {
        LocalDateTime now = LocalDateTime.now();
        String key = buildKey(username, ip);

        LoginRateLimit limit = repo.findById(key)
                .orElseGet(() -> LoginRateLimit.builder()
                        .rateLimitKey(key)
                        .attempts(0)
                        .windowStart(now)
                        .lastAttemptAt(now)
                        .build()
                );

        // reset window
        if (Duration.between(limit.getWindowStart(), now).compareTo(WINDOW) > 0) {
            limit.setAttempts(0);
            limit.setWindowStart(now);
        }

        limit.setAttempts(limit.getAttempts() + 1);
        limit.setLastAttemptAt(now);
        repo.save(limit);

        if (limit.getAttempts() >= MAX_ATTEMPTS) {
            throw new ApiException(
                    429,
                    "LOGIN_RATE_LIMIT",
                    "Too many login attempts. Try again later."
            );
        }
    }

    /** استدعِها إذا login نجح */
    public void reset(String username, String ip) {
        repo.deleteById(buildKey(username, ip));
    }

    private String buildKey(String username, String ip) {
        if (username == null) username = "UNKNOWN";
        if (ip == null) ip = "UNKNOWN";
        return username.toLowerCase().trim() + "|" + ip.trim();
    }

    public void checkGoogle(String ip) {

        LocalDateTime now = LocalDateTime.now();
        String key = "GOOGLE|" + ip;

        LoginRateLimit limit = repo.findById(key)
                .orElseGet(() -> LoginRateLimit.builder()
                        .rateLimitKey(key)
                        .attempts(0)
                        .windowStart(now)
                        .lastAttemptAt(now)
                        .build()
                );

        if (Duration.between(limit.getWindowStart(), now).compareTo(WINDOW) > 0) {
            limit.setAttempts(0);
            limit.setWindowStart(now);
        }

        if (limit.getAttempts() >= MAX_ATTEMPTS) {
            throw new ApiException(
                    429,
                    "GOOGLE_LOGIN_RATE_LIMIT",
                    "Too many Google login attempts"
            );
        }

        limit.setAttempts(limit.getAttempts() + 1);
        limit.setLastAttemptAt(now);
        repo.save(limit);
    }



}
