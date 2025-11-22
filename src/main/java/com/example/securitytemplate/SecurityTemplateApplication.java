package com.example.securitytemplate;

import com.example.securitytemplate.security.user.Role;
import com.example.securitytemplate.security.user.User;
import com.example.securitytemplate.security.user.UserRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.password.PasswordEncoder;

@SpringBootApplication
public class SecurityTemplateApplication {
    public static void main(String[] args) {
        SpringApplication.run(SecurityTemplateApplication.class, args);
    }



//    @Bean
//    CommandLineRunner commandLineRunner(
//            UserRepository userRepository,
//            PasswordEncoder passwordEncoder
//    ) {
//        return args -> {
//            String adminUsername = "admin";
//
//            // check if admin already exists
//            if (userRepository.existsByUsername(adminUsername)) {
//                System.out.println("Admin user already exists.");
//                return;
//            }
//
//            // create admin
//            User admin = User.builder()
//                    .username(adminUsername)
//                    .email("mahmoodselawe5@gmail.com")
//                    .password(passwordEncoder.encode("admin123"))
//                    .role(Role.ADMIN)
//                    .enabled(true)
//                    .otpEnabled(false)
//                    .build();
//
//            userRepository.save(admin);
//
//            System.out.println(">>> ADMIN USER CREATED SUCCESSFULLY <<<");
//            System.out.println("Username: admin");
//            System.out.println("Password: admin123");
//        };
//    }
}
