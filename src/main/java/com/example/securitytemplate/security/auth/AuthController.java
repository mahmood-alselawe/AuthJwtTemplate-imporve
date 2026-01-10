package com.example.securitytemplate.security.auth;

import com.example.securitytemplate.security.auth.dto.*;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(
            @RequestBody LoginRequest request,
            HttpServletRequest httpRequest
    ) {
        return ResponseEntity.ok(authService.login(request, httpRequest));
    }

    @PostMapping("/verify-otp")
    public ResponseEntity<AuthResponse> verifyOtp(
            @RequestBody OtpVerifyRequest request,
            HttpServletRequest httpRequest
    ) {
        return ResponseEntity.ok(authService.  verifyOtp(request, httpRequest));
    }

    @PostMapping("/refresh-token")
    public ResponseEntity<AuthResponse> refresh(
            HttpServletRequest request,
            HttpServletResponse response
    ) {
        return ResponseEntity.ok(authService.refreshFromCookie(request, response));
    }

//    @PostMapping("/logout")
//    public ResponseEntity<String> logout(HttpServletRequest request) {
//        authService.logout(request);
//        return ResponseEntity.ok("Logged out");
//    }

    @PostMapping("/create-user")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> createUser(@RequestBody CreateUserRequest request) {
        authService.createUser(request);
        return ResponseEntity.ok("User created");
    }

    @PostMapping("/change-password")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<String> changePassword(
            @RequestBody ChangePasswordRequest request
    ) {
        authService.adminChangePassword(request);
        return ResponseEntity.ok("Password updated successfully");
    }

    @PostMapping("/otp/channel")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<?> changeOtpChannel(
            @RequestBody ChangeOtpChannelRequest request,
            Authentication authentication
    ) {
        authService.changeOtpChannel(
                authentication.getName(),
                request.getChannel()
        );
        return ResponseEntity.ok("OTP channel updated");
    }

}
