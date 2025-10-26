package edu.nu.owaspapivulnlab.config;

import edu.nu.owaspapivulnlab.service.PasswordService;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import edu.nu.owaspapivulnlab.model.Account;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AccountRepository;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;

/**
 * Secure data seeder with BCrypt password hashing
 * Migrates existing user data to use hashed passwords
 */
@Configuration
public class DataSeeder {
    
    @Bean
    CommandLineRunner seed(AppUserRepository users, AccountRepository accounts, PasswordService passwordService) {
        return args -> {
            if (users.count() == 0) {
                // Create users with BCrypt hashed passwords
                AppUser u1 = users.save(AppUser.builder()
                        .username("alice")
                        .password(passwordService.hashPassword("alice123"))
                        .email("alice@cydea.tech")
                        .role("USER")
                        .isAdmin(false)
                        .build());
                        
                AppUser u2 = users.save(AppUser.builder()
                        .username("bob")
                        .password(passwordService.hashPassword("bob123"))
                        .email("bob@cydea.tech")
                        .role("ADMIN")
                        .isAdmin(true)
                        .build());
                
                // Create accounts for users
                accounts.save(Account.builder()
                        .ownerUserId(u1.getId())
                        .iban("PK00-ALICE")
                        .balance(1000.0)
                        .build());
                        
                accounts.save(Account.builder()
                        .ownerUserId(u2.getId())
                        .iban("PK00-BOB")
                        .balance(5000.0)
                        .build());
            } else {
                // Migrate existing users to BCrypt if they still have plaintext passwords
                users.findAll().forEach(user -> {
                    if (!user.getPassword().startsWith("$2a$")) { // BCrypt hash starts with $2a$
                        user.setPassword(passwordService.hashPassword(user.getPassword()));
                        users.save(user);
                    }
                });
            }
        };
    }
}
