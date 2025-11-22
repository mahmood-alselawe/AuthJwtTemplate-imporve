package com.example.securitytemplate.security.auth;

import com.example.securitytemplate.security.JwtService;
import com.example.securitytemplate.security.auth.dto.*;
import com.example.securitytemplate.security.otp.OtpService;
import com.example.securitytemplate.security.token.Token;
import com.example.securitytemplate.security.token.TokenRepository;
import com.example.securitytemplate.security.token.TokenType;
import com.example.securitytemplate.security.user.User;
import com.example.securitytemplate.security.user.UserRepository;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.time.ZoneId;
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

    public AuthResponse login(LoginRequest request) {

        User user = findUserByIdentifier(request.getUsername());

        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        user.getUsername(),
                        request.getPassword()
                )
        );

        if (user.isOtpEnabled()) {
            otpService.generateAndSendLoginOtp(user.getUsername());
            AuthResponse response = new AuthResponse();
            response.setOtpRequired(true);
            return response;
        }

        return generateTokensResponse(user);
    }

    public AuthResponse verifyOtp(OtpVerifyRequest request) {
        otpService.verifyLoginOtp(request.getUsername(), request.getCode());

        User user = userRepository.findByUsername(request.getUsername())
                .orElseThrow(() -> new RuntimeException("User not found"));

        return generateTokensResponse(user);
    }

    public AuthResponse refreshToken(RefreshTokenRequest request) {
        String refreshToken = request.getRefreshToken();
        String username = jwtService.extractUsername(refreshToken);

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found"));

        Token storedToken = tokenRepository.findByToken(refreshToken)
                .orElseThrow(() -> new RuntimeException("Refresh token not found"));

        if (storedToken.isExpired() || storedToken.isRevoked()
                || storedToken.getTokenType() != TokenType.REFRESH) {
            throw new RuntimeException("Invalid refresh token");
        }

        return generateTokensResponse(user);
    }

    @Transactional
    protected AuthResponse generateTokensResponse(User user) {
        String accessToken = jwtService.generateAccessToken(user);
        String refreshToken = jwtService.generateRefreshToken(user);

        revokeAllUserTokens(user);

        LocalDateTime now = LocalDateTime.now();
        Token access = Token.builder()
                .token(accessToken)
                .tokenType(TokenType.ACCESS)
                .user(user)
                .revoked(false)
                .expired(false)
                .createdAt(now)
                .expiresAt(
                        now.plusNanos(jwtService.getAccessExpirationMillis() * 1_000_000)
                )
                .build();

        Token refresh = Token.builder()
                .token(refreshToken)
                .tokenType(TokenType.REFRESH)
                .user(user)
                .revoked(false)
                .expired(false)
                .createdAt(now)
                .expiresAt(
                        now.plusNanos(jwtService.getRefreshExpirationMillis() * 1_000_000)
                )
                .build();

        tokenRepository.save(access);
        tokenRepository.save(refresh);

        AuthResponse response = new AuthResponse();
        response.setAccessToken(accessToken);
        response.setRefreshToken(refreshToken);
        response.setAccessTokenCreatedAt(access.getCreatedAt().atZone(ZoneId.systemDefault()).toInstant());
        response.setAccessTokenExpiresAt(access.getExpiresAt().atZone(ZoneId.systemDefault()).toInstant());
        response.setUsername(user.getUsername());
        response.setRole(user.getRole().name());
        response.setPermissions(
                user.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .toList()
        );
        response.setOtpRequired(false);
        return response;
    }

    private void revokeAllUserTokens(User user) {
        List<Token> validTokens = tokenRepository.findAllByUserAndExpiredFalseAndRevokedFalse(user);
        if (validTokens.isEmpty()) {
            return;
        }
        validTokens.forEach(t -> {
            t.setExpired(true);
            t.setRevoked(true);
        });
        tokenRepository.saveAll(validTokens);
    }


    public void createUser(CreateUserRequest request) {
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new RuntimeException("Username exists");
        }

        User user = User.builder()
                .username(request.getUsername())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .role(request.getRole())
                .enabled(true)
                .otpEnabled(true)
                .build();

        userRepository.save(user);
    }


    private User findUserByIdentifier(String identifier) {

        return userRepository.findByUsername(identifier)
                .or(() -> userRepository.findByEmail(identifier))
                .or(() -> userRepository.findByPhone(identifier))
                .orElseThrow(() -> new RuntimeException("User not found"));
    }

    public void adminChangePassword(ChangePasswordRequest request) {

        if (!request.getNewPassword().equals(request.getConfirmPassword())) {
            throw new RuntimeException("Passwords do not match");
        }

        User user = userRepository.findByUsername(request.getUsername())
                .orElseThrow(() -> new RuntimeException("User not found"));

        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        userRepository.save(user);

        revokeAllUserTokens(user);
    }

    public void logout(HttpServletRequest request) {
        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            return;
        }

        String jwt = authHeader.substring(7);
        tokenRepository.findByToken(jwt).ifPresent(token -> {
            token.setExpired(true);
            token.setRevoked(true);
            tokenRepository.save(token);
        });
    }

}
