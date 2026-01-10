package com.example.securitytemplate.security.otp;

import com.example.securitytemplate.security.GlobalException.ApiException;
import com.example.securitytemplate.security.email.EmailService;
import com.example.securitytemplate.security.user.User;
import com.example.securitytemplate.security.user.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Random;

@Service
@RequiredArgsConstructor
public class OtpService {

    private final OtpCodeRepository otpCodeRepository;
    private final UserRepository userRepository;
    private final OtpDispatcher otpDispatcher;
    private final OtpRateLimitService otpRateLimitService;

    public void generateAndSendLoginOtp(String username) {

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new ApiException(404, "USER_NOT_FOUND", "User not found"));

        if (!user.isOtpEnabled()) return;

        OtpChannel channel = (user.getOtpChannel() != null) ? user.getOtpChannel() : OtpChannel.EMAIL;

        String destination = resolveDestination(user, channel);
        if (destination == null || destination.isBlank()) {
            throw new ApiException(
                    400,
                    "OTP_DESTINATION_MISSING",
                    "OTP destination not configured (email/phone)"
            );
        }

        // ✅ rate limit SEND (قبل الإنشاء/الإرسال)
        otpRateLimitService.checkSend(user.getUsername(), OtpType.LOGIN);

        String code = String.format("%06d", new java.security.SecureRandom().nextInt(1_000_000));

        OtpCode otp = OtpCode.builder()
                .code(code)
                .type(OtpType.LOGIN)
                .channel(channel)
                .destination(destination)
                .expiresAt(LocalDateTime.now().plusMinutes(5))
                .used(false)
                .user(user)
                .build();

        otpCodeRepository.save(otp);

        try {
            otpDispatcher.send(channel, destination, code);
        } catch (Exception e) {
            // optional: rollback logic / mark used=false etc.
            throw new ApiException(500, "OTP_SEND_FAILED", "Failed to send OTP");
        }
    }

    public void verifyLoginOtp(String username, String code) {

        // ✅ rate limit VERIFY (قبل التحقق)
        otpRateLimitService.checkVerify(username, OtpType.LOGIN);

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new ApiException(404, "USER_NOT_FOUND", "User not found"));

        OtpCode otp = otpCodeRepository
                .findTopByUserAndTypeAndUsedIsFalseOrderByIdDesc(user, OtpType.LOGIN)
                .orElseThrow(() -> new ApiException(404, "OTP_NOT_FOUND", "OTP not found"));

        if (otp.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new ApiException(400, "OTP_EXPIRED", "OTP expired");
        }
        if (!otp.getCode().equals(code)) {
            throw new ApiException(400, "OTP_INVALID", "Invalid OTP");
        }

        otp.setUsed(true);
        otpCodeRepository.save(otp);

        otpRateLimitService.reset(username, OtpType.LOGIN);
    }

    private String resolveDestination(User user, OtpChannel channel) {
        return switch (channel) {
            case EMAIL -> user.getEmail();
            case SMS, WHATSAPP -> user.getPhone();
        };
    }

}
