package com.example.securitytemplate.security.token;

import com.example.securitytemplate.security.user.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface TokenRepository extends JpaRepository<Token, Long> {

    Optional<Token> findByToken(String token);

    // للـ REFRESH (الجديد)
    Optional<Token> findByTokenHash(String tokenHash);

    List<Token> findAllByUserAndExpiredFalseAndRevokedFalse(User user);

    @Modifying
    @Query("""
   update Token t
   set t.expired = true, t.revoked = true
   where t.user = :user and t.tokenType = 'REFRESH'
""")
    void revokeAllRefreshTokensByUser(@Param("user") User user);


    @Modifying
    @Query("""
 update Token t set t.expired = true, t.revoked = true
 where t.user = :user and t.tokenType = 'REFRESH' and t.deviceHash = :deviceHash
""")
    void revokeRefreshTokensByUserAndDevice(User user, String deviceHash);
}
