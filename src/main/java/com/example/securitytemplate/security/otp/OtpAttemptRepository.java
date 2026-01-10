package com.example.securitytemplate.security.otp;

import org.springframework.data.jpa.repository.JpaRepository;

public interface OtpAttemptRepository extends JpaRepository<OtpAttempt,String> {
}
