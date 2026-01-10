package com.example.securitytemplate.security.otp;

import com.example.securitytemplate.security.GlobalException.ApiException;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class OtpRateLimitService {

    private static final int MAX_VERIFY_ATTEMPTS = 5;
    private static final Duration VERIFY_WINDOW = Duration.ofMinutes(5);

    private static final int MAX_SEND_ATTEMPTS = 3;
    private static final Duration SEND_WINDOW = Duration.ofMinutes(10);

    private final OtpAttemptRepository repo;

    public void checkVerify(String username, OtpType type) {
        check(username, type, MAX_VERIFY_ATTEMPTS, VERIFY_WINDOW, "OTP_VERIFY_LIMIT");
    }

    public void checkSend(String username, OtpType type) {
        check(username, type, MAX_SEND_ATTEMPTS, SEND_WINDOW, "OTP_SEND_LIMIT");
    }

    private void check(
            String username,
            OtpType type,
            int max,
            Duration window,
            String errorCode
    ) {
        LocalDateTime now = LocalDateTime.now();

        String rateLimitKey = buildKey(username, type);

        OtpAttempt attempt = repo.findById(rateLimitKey)
                .orElseGet(() -> OtpAttempt.builder()
                        .rateLimitKey(rateLimitKey)  // ✅ هنا التغيير
                        .attempts(0)
                        .windowStart(now)
                        .lastAttemptAt(now)
                        .build()
                );

        if (Duration.between(attempt.getWindowStart(), now).compareTo(window) > 0) {
            attempt.setAttempts(0);
            attempt.setWindowStart(now);
        }

        if (attempt.getAttempts() >= max) {
            throw new ApiException(
                    429,
                    errorCode,
                    "Too many OTP attempts, try later"
            );
        }

        attempt.setAttempts(attempt.getAttempts() + 1);
        attempt.setLastAttemptAt(now);
        repo.save(attempt);
    }

    public void reset(String username, OtpType type) {
        repo.deleteById(buildKey(username, type));
    }

    private String buildKey(String username, OtpType type) {
        if (username == null) username = "UNKNOWN";
        return username.toLowerCase().trim() + "|" + type.name();
    }
}
