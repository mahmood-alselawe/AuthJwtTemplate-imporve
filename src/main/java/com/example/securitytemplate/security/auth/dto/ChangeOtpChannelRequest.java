package com.example.securitytemplate.security.auth.dto;

import com.example.securitytemplate.security.otp.OtpChannel;
import lombok.Data;

@Data
public class ChangeOtpChannelRequest {
    private OtpChannel channel;
}
