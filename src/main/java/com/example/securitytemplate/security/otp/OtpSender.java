package com.example.securitytemplate.security.otp;

public interface OtpSender {
    OtpChannel channel();
    void send(String destination, String code);
}
