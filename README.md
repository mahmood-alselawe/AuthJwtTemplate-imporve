# Security Template HS256

Spring Boot 3 security template with:

- JWT (HS256) access & refresh tokens
- Secret key loaded from environment variable
- OTP-based login (email)
- Logout with token revocation
- Roles & permissions (ROLE + granular permissions)
- MySQL persistence

## How to run

1. Set environment variables:

   - `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`
   - `JWT_SECRET` (use a long random string)
   - `MAIL_HOST`, `MAIL_PORT`, `MAIL_USERNAME`, `MAIL_PASSWORD`

2. Build and run:

   ```bash
   mvn spring-boot:run
   ```

3. Available endpoints:

   - `POST /api/v1/auth/login` — username + password, sends OTP if enabled
   - `POST /api/v1/auth/verify-otp` — username + code, returns tokens
   - `POST /api/v1/auth/refresh-token` — refresh token, returns new tokens
   - `POST /api/v1/auth/logout` — revokes current access token
