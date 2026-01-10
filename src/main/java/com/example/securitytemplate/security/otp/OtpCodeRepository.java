package com.example.securitytemplate.security.otp;

import com.example.securitytemplate.security.user.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.util.Optional;

public interface OtpCodeRepository extends JpaRepository<OtpCode, Long> {

    Optional<OtpCode> findTopByUserAndTypeAndUsedIsFalseOrderByIdDesc(User user, OtpType type);

    @Modifying
    @Query("""
update OtpCode o
set o.used = true
where o.user = :user
and o.type = :type
and o.used = false
""")
    void invalidateAll(User user, OtpType type);
}
