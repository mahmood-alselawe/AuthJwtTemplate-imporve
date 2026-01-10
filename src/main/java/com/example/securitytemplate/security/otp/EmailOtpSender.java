package com.example.securitytemplate.security.otp;

import com.example.securitytemplate.security.email.EmailService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class EmailOtpSender implements OtpSender {

    private final EmailService emailService;

    @Override
    public OtpChannel channel() {
        return OtpChannel.EMAIL;
    }

    @Override
    public void send(String destination, String code) {
        emailService.send(
                destination,
                "Your OTP Code",
                "Your OTP code is: " + code + " (valid for 5 minutes)"
        );
    }


}
