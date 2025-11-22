package com.example.securitytemplate.security.otp;

import com.example.securitytemplate.security.email.EmailService;
import com.example.securitytemplate.security.user.User;
import com.example.securitytemplate.security.user.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Random;

@Service
@RequiredArgsConstructor
public class OtpService {

    private final OtpCodeRepository otpCodeRepository;
    private final UserRepository userRepository;
    private final EmailService emailService;

    public void generateAndSendLoginOtp(String username) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found"));

        String code = String.format("%06d", new Random().nextInt(999999));

        OtpCode otp = OtpCode.builder()
                .code(code)
                .type(OtpType.LOGIN)
                .expiresAt(LocalDateTime.now().plusMinutes(5))
                .used(false)
                .user(user)
                .build();

        otpCodeRepository.save(otp);

        String subject = "Your Login OTP Code";
        String body = "Your OTP code is: " + code + " (valid for 5 minutes)";
        emailService.send(user.getEmail(), subject, body);
    }

    public void verifyLoginOtp(String username, String code) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found"));

        OtpCode otp = otpCodeRepository
                .findTopByUserAndTypeAndUsedIsFalseOrderByIdDesc(user, OtpType.LOGIN)
                .orElseThrow(() -> new RuntimeException("OTP not found"));

        if (otp.getExpiresAt().isBefore(LocalDateTime.now())) {
            throw new RuntimeException("OTP expired");
        }

        if (!otp.getCode().equals(code)) {
            throw new RuntimeException("Invalid OTP");
        }

        otp.setUsed(true);
        otpCodeRepository.save(otp);
    }
}
