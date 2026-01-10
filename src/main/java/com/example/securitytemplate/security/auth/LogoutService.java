package com.example.securitytemplate.security.auth;

import com.example.securitytemplate.security.token.DeviceHashService;
import com.example.securitytemplate.security.token.TokenRepository;
import com.example.securitytemplate.security.user.User;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class LogoutService implements LogoutHandler {

    private final TokenRepository tokenRepository;
    private final DeviceHashService deviceHashService;

    @Override
    @Transactional
    public void logout(HttpServletRequest request,
                       HttpServletResponse response,
                       Authentication authentication) {

        // read flag: /api/v1/auth/logout?all=true
        boolean all = "true".equalsIgnoreCase(request.getParameter("all"));

        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            // still delete cookie for safety
            deleteRefreshCookie(response);
            return;
        }

        String accessToken = authHeader.substring(7);

        // 1) Revoke access token (if stored)
        tokenRepository.findByToken(accessToken).ifPresent(token -> {
            token.setExpired(true);
            token.setRevoked(true);
            tokenRepository.save(token);
        });

        // 2) Revoke refresh tokens
        if (authentication != null && authentication.getPrincipal() instanceof User user) {

            if (all) {
                // B) logout all devices
                tokenRepository.revokeAllRefreshTokensByUser(user);
            } else {
                // A) logout this device only
                String deviceHash = deviceHashService.build(request);
                tokenRepository.revokeRefreshTokensByUserAndDevice(user, deviceHash);
            }
        }

        // 3) Delete refresh cookie
        deleteRefreshCookie(response);
    }

    private void deleteRefreshCookie(HttpServletResponse response) {
        ResponseCookie delete = ResponseCookie.from("refresh_token", "")
                .httpOnly(true)
                .secure(false) // true in prod
                .sameSite("Strict")
                .path("/api/v1/auth") // MUST match refresh cookie path
                .maxAge(0)
                .build();

        response.addHeader(HttpHeaders.SET_COOKIE, delete.toString());
    }
}
