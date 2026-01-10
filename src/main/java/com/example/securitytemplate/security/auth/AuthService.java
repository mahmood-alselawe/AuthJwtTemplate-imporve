package com.example.securitytemplate.security.auth;

import com.example.securitytemplate.security.GlobalException.ApiException;
import com.example.securitytemplate.security.JwtService;
import com.example.securitytemplate.security.auth.dto.*;
import com.example.securitytemplate.security.otp.OtpChannel;
import com.example.securitytemplate.security.otp.OtpService;
import com.example.securitytemplate.security.token.*;
import com.example.securitytemplate.security.user.User;
import com.example.securitytemplate.security.user.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Arrays;
import java.util.List;

@Service
@RequiredArgsConstructor
public class AuthService {


    private final AuthenticationManager authenticationManager;
    private final UserRepository userRepository;
    private final JwtService jwtService;
    private final TokenRepository tokenRepository;
    private final OtpService otpService;
    private final PasswordEncoder passwordEncoder;
    private final RefreshRateLimitService refreshRateLimitService;
    private final LoginRateLimitService loginRateLimitService;
    private final TokenHashService tokenHashService;
    private final DeviceHashService deviceHashService;



    /* =========================
       LOGIN
       ========================= */
    public AuthResponse login(LoginRequest request, HttpServletRequest httpRequest) {

        String ip = clientIp(httpRequest);

        loginRateLimitService.check(request.getUsername(), ip);

        User user = findUserByIdentifier(request.getUsername());

        try {
            authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            user.getUsername(),
                            request.getPassword()
                    )
            );
        } catch (AuthenticationException ex) {
            // 2) on failure: increment attempts
            loginRateLimitService.onFailure(request.getUsername(), ip);
            // رجّع نفس exception أو ApiException حسب أسلوبك
            throw new ApiException(401, "BAD_CREDENTIALS", "Invalid username or password");
        }

        // 3) success: reset attempts
        loginRateLimitService.reset(request.getUsername(), ip);

        if (user.isOtpEnabled()) {
            otpService.generateAndSendLoginOtp(user.getUsername());
            AuthResponse response = new AuthResponse();
            response.setOtpRequired(true);
            return response;
        }

        return generateTokensResponse(user, httpRequest);
    }

    /* =========================
       VERIFY OTP
       ========================= */
    public AuthResponse verifyOtp(
            OtpVerifyRequest request,
            HttpServletRequest httpRequest
    ) {
        otpService.verifyLoginOtp(request.getUsername(), request.getCode());

        User user = userRepository.findByUsername(request.getUsername())
                .orElseThrow(() ->
                        new ApiException(404, "USER_NOT_FOUND", "User not found")
                );

        return generateTokensResponse(user, httpRequest);
    }

    /* =========================
       REFRESH TOKEN (COOKIE ONLY)
       ========================= */

    public AuthResponse refreshFromCookie(HttpServletRequest request, HttpServletResponse response) {

        // 1) Extract refresh token from cookie
        String refreshToken = extractCookie(request, "refresh_token");

        // 2) Must be a refresh JWT
        if (!jwtService.isRefreshToken(refreshToken)) {
            throw new ApiException(401, "INVALID_REFRESH", "Invalid refresh token");
        }

        // 3) Hash it (we never rate-limit by raw token)
        String refreshHash = tokenHashService.sha256Hex(refreshToken);

        // 4) Rate limit by HASH
        refreshRateLimitService.check(refreshHash);

        // 5) Extract username
        String username = jwtService.extractUsername(refreshToken);

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new ApiException(401, "USER_NOT_FOUND", "User not found"));

        // 6) Lookup stored refresh token by HASH first, fallback legacy (if you had plain stored before)
        Token storedToken = tokenRepository.findByTokenHash(refreshHash)
                .orElseGet(() -> tokenRepository.findByToken(refreshToken).orElse(null));

        if (storedToken == null) {
            throw new ApiException(401, "INVALID_REFRESH", "Refresh token not found");
        }

        // 7) Validate stored token
        if (storedToken.getTokenType() != TokenType.REFRESH) {
            throw new ApiException(401, "INVALID_REFRESH", "Not a refresh token");
        }
        if (storedToken.isExpired() || storedToken.isRevoked()) {
            throw new ApiException(401, "INVALID_REFRESH", "Refresh token expired or revoked");
        }

        // 8) Device binding (UA + IP prefix)
        String currentDeviceHash = deviceHashService.build(request);

        // legacy UA-only hash (in case you had old data)
        String ua = request.getHeader("User-Agent");
        if (ua == null) ua = "UNKNOWN";
        String legacyDeviceHash = tokenHashService.sha256Hex(ua);

        // Upgrade device hash if missing / legacy
        if (storedToken.getDeviceHash() == null || storedToken.getDeviceHash().equals(legacyDeviceHash)) {
            storedToken.setDeviceHash(currentDeviceHash);
            tokenRepository.save(storedToken);
        } else if (!storedToken.getDeviceHash().equals(currentDeviceHash)) {
            throw new ApiException(401, "DEVICE_MISMATCH", "Refresh token used from another device/network");
        }

        // 9) Migrate legacy (plain -> hash only)
        if (storedToken.getTokenHash() == null) {
            storedToken.setTokenHash(refreshHash);
            storedToken.setToken(null); // do not store raw token
            tokenRepository.save(storedToken);
        }

        // 10) Rotate tokens (your generateTokensResponse revokes old refresh tokens for SAME device)
        AuthResponse auth = generateTokensResponse(user, request);

        // 11) Set new refresh cookie
        ResponseCookie cookie = ResponseCookie.from("refresh_token", auth.getRefreshToken())
                .httpOnly(true)
                .secure(false) // true in prod
                .sameSite("Strict")
                .path("/api/v1/auth")  // IMPORTANT: same path as logout delete
                .maxAge(Duration.ofDays(30))
                .build();

        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());

        // 12) Reset rate limit window
        refreshRateLimitService.reset(refreshHash);

        return auth;
    }


    /* =========================
       TOKEN GENERATION
       ========================= */
    @Transactional
    protected AuthResponse generateTokensResponse(User user, HttpServletRequest request) {

        String accessToken = jwtService.generateAccessToken(user);
        String refreshToken = jwtService.generateRefreshToken(user);
        String refreshHash = tokenHashService.sha256Hex(refreshToken);


        String deviceHash = deviceHashService.build(request);


        // ✅ revoke old refresh tokens for same device
        tokenRepository.revokeRefreshTokensByUserAndDevice(user, deviceHash);

//        revokeAllUserTokens(user);

        LocalDateTime now = LocalDateTime.now();

        Token access = Token.builder()
                .token(accessToken)
                .tokenHash(null)
                .tokenType(TokenType.ACCESS)
                .user(user)
                .revoked(false)
                .expired(false)
                .createdAt(now)
                .expiresAt(now.plusNanos(jwtService.getAccessExpirationMillis() * 1_000_000))
                .build();

//        String deviceHash = deviceHashService.build(request);


        Token refresh = Token.builder()
                .token(null)              // ✅ DO NOT STORE REFRESH TOKEN
                .tokenHash(refreshHash)   // ✅ STORE HASH ONLY
                .tokenType(TokenType.REFRESH)
                .user(user)
                .deviceHash(deviceHash)
                .revoked(false)
                .expired(false)
                .createdAt(now)
                .expiresAt(now.plusNanos(jwtService.getRefreshExpirationMillis() * 1_000_000))
                .build();

        tokenRepository.save(access);
        tokenRepository.save(refresh);

        AuthResponse res = new AuthResponse();
        res.setAccessToken(accessToken);
        res.setRefreshToken(refreshToken); // ✅ send to client only
        res.setAccessTokenCreatedAt(access.getCreatedAt().atZone(ZoneId.systemDefault()).toInstant());
        res.setAccessTokenExpiresAt(access.getExpiresAt().atZone(ZoneId.systemDefault()).toInstant());
        res.setUsername(user.getUsername());
        res.setRole(user.getRole().name());
        res.setPermissions(user.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList());
        res.setOtpRequired(false);

        return res;
    }


    /* =========================
       LOGOUT
       ========================= */
//    public void logout(HttpServletRequest request) {
//        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
//        if (authHeader == null || !authHeader.startsWith("Bearer ")) return;
//
//        String jwt = authHeader.substring(7);
//        tokenRepository.findByToken(jwt).ifPresent(token -> {
//            token.setExpired(true);
//            token.setRevoked(true);
//            tokenRepository.save(token);
//        });
//    }

    /* =========================
       HELPERS
       ========================= */

    private void revokeAllUserTokens(User user) {
        List<Token> validTokens = tokenRepository.findAllByUserAndExpiredFalseAndRevokedFalse(user);
        if (validTokens.isEmpty()) return;

        validTokens.forEach(t -> {
            t.setExpired(true);
            t.setRevoked(true);
        });
        tokenRepository.saveAll(validTokens);
    }


    private String extractCookie(HttpServletRequest request, String name) {
        if (request.getCookies() == null) {
            throw new ApiException(401, "NO_REFRESH", "No refresh cookie");
        }

        return Arrays.stream(request.getCookies())
                .filter(c -> name.equals(c.getName()))
                .findFirst()
                .orElseThrow(() -> new ApiException(401, "NO_REFRESH", "No refresh cookie"))
                .getValue();
    }

    private User findUserByIdentifier(String identifier) {
        return userRepository.findByUsername(identifier)
                .or(() -> userRepository.findByEmail(identifier))
                .or(() -> userRepository.findByPhone(identifier))
                .orElseThrow(() -> new ApiException(404, "USER_NOT_FOUND", "User not found"));
    }




    public void createUser(CreateUserRequest request) {

        if (userRepository.existsByUsername(request.getUsername())) {
            throw new ApiException(409, "USERNAME_EXISTS", "Username already exists");
        }

        if (userRepository.existsByEmail(request.getEmail())) {
            throw new ApiException(409, "EMAIL_EXISTS", "Email already exists");
        }
        OtpChannel channel = request.getOtpChannel() != null ? request.getOtpChannel() : OtpChannel.EMAIL;


        User user = User.builder()
                .username(request.getUsername())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .role(request.getRole())
                .enabled(true)
                .otpEnabled(true) // ✅ OTP enabled by default for admin-created users
                .otpChannel(channel)
                .build();

        userRepository.save(user);
    }

    public void adminChangePassword(ChangePasswordRequest request) {

        if (!request.getNewPassword().equals(request.getConfirmPassword())) {
            throw new ApiException(
                    400,
                    "PASSWORD_MISMATCH",
                    "Passwords do not match"
            );
        }

        User user = userRepository.findByUsername(request.getUsername())
                .orElseThrow(() ->
                        new ApiException(404, "USER_NOT_FOUND", "User not found")
                );

        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        userRepository.save(user);

        // 🔥 Important security step
        revokeAllUserTokens(user);
    }


    public void changeOtpChannel(String username, OtpChannel channel) {

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found"));

        // 🔐 تحقق من توفر destination
        switch (channel) {
            case EMAIL -> {
                if (user.getEmail() == null) {
                    throw new RuntimeException("Email not configured");
                }
            }
            case SMS, WHATSAPP -> {
                if (user.getPhone() == null) {
                    throw new RuntimeException("Phone number not configured");
                }
            }
        }

        user.setOtpChannel(channel);
        userRepository.save(user);
    }


    private String clientIp(HttpServletRequest request) {
        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) return xff.split(",")[0].trim();
        String xri = request.getHeader("X-Real-IP");
        if (xri != null && !xri.isBlank()) return xri.trim();
        return request.getRemoteAddr();
    }








}
