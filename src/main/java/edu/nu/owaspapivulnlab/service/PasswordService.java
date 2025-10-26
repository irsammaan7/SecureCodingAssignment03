package edu.nu.owaspapivulnlab.service;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * Service for secure password operations using BCrypt
 * Replaces plaintext password storage with proper hashing
 */
@Service
public class PasswordService {
    
    private final PasswordEncoder passwordEncoder;
    
    public PasswordService() {
        // Use BCrypt with strength 12 for security
        this.passwordEncoder = new BCryptPasswordEncoder(12);
    }
    
    /**
     * Hash a plaintext password using BCrypt
     * @param plainPassword the plaintext password
     * @return the hashed password
     */
    public String hashPassword(String plainPassword) {
        return passwordEncoder.encode(plainPassword);
    }
    
    /**
     * Verify a plaintext password against a hashed password
     * @param plainPassword the plaintext password to verify
     * @param hashedPassword the stored hashed password
     * @return true if the password matches, false otherwise
     */
    public boolean verifyPassword(String plainPassword, String hashedPassword) {
        return passwordEncoder.matches(plainPassword, hashedPassword);
    }
}
