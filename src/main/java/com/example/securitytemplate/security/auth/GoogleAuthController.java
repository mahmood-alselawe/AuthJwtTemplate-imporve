package com.example.securitytemplate.security.auth;

import com.example.securitytemplate.security.auth.dto.AuthResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth/google")
@RequiredArgsConstructor
public class GoogleAuthController {

    private final GoogleAuthService googleAuthService;
    private final AuthService authService;

    @GetMapping("/login")
    public ResponseEntity<Void> login() {
        return ResponseEntity.status(302)
                .header("Location", googleAuthService.buildGoogleLoginUrl())
                .build();
    }

    @GetMapping("/callback")
    public ResponseEntity<Void> callback(
            @RequestParam("code") String code,
            HttpServletRequest request,
            HttpServletResponse response
    ) {
        googleAuthService.handleCallback(code, request, response);

        return ResponseEntity.status(302)
                .header("Location", googleAuthService.getFrontendRedirectUri())
                .build();
    }

    @GetMapping("/me")
    public ResponseEntity<AuthResponse> me(
            HttpServletRequest request,
            HttpServletResponse response
    ) {
        return ResponseEntity.ok(authService.refreshFromCookie(request,response));
    }




}
