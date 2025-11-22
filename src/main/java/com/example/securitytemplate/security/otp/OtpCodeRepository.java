package com.example.securitytemplate.security.otp;

import com.example.securitytemplate.security.user.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface OtpCodeRepository extends JpaRepository<OtpCode, Long> {

    Optional<OtpCode> findTopByUserAndTypeAndUsedIsFalseOrderByIdDesc(User user, OtpType type);
}
