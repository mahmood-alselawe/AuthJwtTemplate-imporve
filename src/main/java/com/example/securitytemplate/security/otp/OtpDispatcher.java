package com.example.securitytemplate.security.otp;




import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

@Service
public class OtpDispatcher {

    private final Map<OtpChannel, OtpSender> senders;

    public OtpDispatcher(List<OtpSender> senderList) {
        this.senders = senderList.stream()
                .collect(Collectors.toMap(OtpSender::channel, s -> s));
    }

    public void send(OtpChannel channel, String destination, String code) {
        OtpSender sender = senders.get(channel);
        if (sender == null) {
            throw new RuntimeException("Unsupported OTP channel: " + channel);
        }
        sender.send(destination, code);
    }

}
