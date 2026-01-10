package com.example.securitytemplate.security.auth;

import com.example.securitytemplate.security.JwtService;

import com.example.securitytemplate.security.auth.dto.AuthResponse;
import com.example.securitytemplate.security.token.LoginRateLimitService;
import com.example.securitytemplate.security.token.Token;
import com.example.securitytemplate.security.token.TokenRepository;
import com.example.securitytemplate.security.token.TokenType;
import com.example.securitytemplate.security.user.Role;
import com.example.securitytemplate.security.user.User;
import com.example.securitytemplate.security.user.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

import java.time.Duration;
import java.time.LocalDateTime;

import java.util.Map;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class GoogleAuthService {

    private final UserRepository userRepository;
    private final JwtService jwtService;
    private final TokenRepository tokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthService authService;
    private final LoginRateLimitService loginRateLimitService;


    @Value("${google.client-id}")
    private String clientId;

    @Value("${google.client-secret}")
    private String clientSecret;

    @Value("${google.redirect-uri}")
    private String backendRedirectUri;

    @Value("${google.frontend-redirect-uri}")
    private String frontendRedirectUri;

    public String buildGoogleLoginUrl() {

        return "https://accounts.google.com/o/oauth2/v2/auth?"
                + "client_id=" + clientId
                + "&redirect_uri=" + backendRedirectUri
                + "&response_type=code"
                + "&scope=email%20profile"
                + "&access_type=offline"
                + "&prompt=consent";
    }


    public void handleCallback(
            String code,
            HttpServletRequest request,
            HttpServletResponse response
    ) {

        RestTemplate rest = new RestTemplate();
        String ip = request.getRemoteAddr();
        loginRateLimitService.checkGoogle(ip);

        // 1️⃣ Exchange code → Google access token
        Map<String, Object> tokenResponse = rest.postForObject(
                "https://oauth2.googleapis.com/token",
                Map.of(
                        "code", code,
                        "client_id", clientId,
                        "client_secret", clientSecret,
                        "redirect_uri", backendRedirectUri,
                        "grant_type", "authorization_code"
                ),
                Map.class
        );

        String googleAccessToken = (String) tokenResponse.get("access_token");

        // 2️⃣ Get Google user info
        Map<String, Object> googleUser = rest.getForObject(
                "https://www.googleapis.com/oauth2/v2/userinfo?access_token=" + googleAccessToken,
                Map.class
        );

        String email = (String) googleUser.get("email");

        // 3️⃣ Find or create user
        User user = userRepository.findByEmail(email)
                .orElseGet(() ->
                        userRepository.save(
                                User.builder()
                                        .email(email)
                                        .username(email)
                                        .password(passwordEncoder.encode(UUID.randomUUID().toString()))
                                        .role(Role.USER)
                                        .enabled(true)
                                        .otpEnabled(false)
                                        .build()
                        )
                );

        // 4️⃣ Generate Access + Refresh using SAME AuthService
        AuthResponse auth = authService.generateTokensResponse(user,request);

        // 5️⃣ Store REFRESH token in HttpOnly Cookie
        ResponseCookie refreshCookie = ResponseCookie
                .from("refresh_token", auth.getRefreshToken())
                .httpOnly(true)
                .secure(false) // true في production
                .sameSite("Strict")
                .path("/api/v1/auth")
                .maxAge(Duration.ofDays(30))
                .build();

        response.addHeader(HttpHeaders.SET_COOKIE, refreshCookie.toString());
    }

    public String getFrontendRedirectUri() {
        return frontendRedirectUri;
    }





    private void revokeAllUserTokens(User user) {
        tokenRepository.findAllByUserAndExpiredFalseAndRevokedFalse(user)
                .forEach(t -> { t.setExpired(true); t.setRevoked(true); });

        tokenRepository.saveAll(
                tokenRepository.findAllByUserAndExpiredFalseAndRevokedFalse(user)
        );
    }







}
