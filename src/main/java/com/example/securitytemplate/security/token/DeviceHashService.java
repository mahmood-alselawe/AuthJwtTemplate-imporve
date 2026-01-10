package com.example.securitytemplate.security.token;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

@Service
public class DeviceHashService {

    public String build(HttpServletRequest request) {

        String ua = request.getHeader("User-Agent");
        if (ua == null) ua = "UNKNOWN";

        String ip = extractClientIp(request);
        String ipPrefix = extractIpPrefix(ip);

        return sha256Hex(ua + "|" + ipPrefix);
    }

    private String extractClientIp(HttpServletRequest request) {
        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            return xff.split(",")[0].trim();
        }

        String xri = request.getHeader("X-Real-IP");
        if (xri != null && !xri.isBlank()) return xri.trim();

        return request.getRemoteAddr();
    }


    private String extractIpPrefix(String ip) {
        // IPv4 only (كافي 99%)
        if (ip == null) return "0.0.0";

        String[] parts = ip.split("\\.");
        if (parts.length >= 3) {
            return parts[0] + "." + parts[1] + "." + parts[2];
        }
        return ip;
    }

    private String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) sb.append(String.format("%02x", b));
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("Hashing error", e);
        }
    }



}
