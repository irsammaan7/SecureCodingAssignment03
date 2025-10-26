package edu.nu.owaspapivulnlab.web;

import edu.nu.owaspapivulnlab.dto.UserRegistrationDto;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;
import edu.nu.owaspapivulnlab.service.JwtService;
import edu.nu.owaspapivulnlab.service.PasswordService;
import edu.nu.owaspapivulnlab.service.RateLimitService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

/**
 * Secure authentication controller with BCrypt, rate limiting, and proper validation
 * Fixes API2 (Broken Authentication) and API4 (Unrestricted Resource Consumption)
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {
    private final AppUserRepository users;
    private final JwtService jwt;
    private final PasswordService passwordService;
    private final RateLimitService rateLimitService;

    public AuthController(AppUserRepository users, JwtService jwt, PasswordService passwordService, RateLimitService rateLimitService) {
        this.users = users;
        this.jwt = jwt;
        this.passwordService = passwordService;
        this.rateLimitService = rateLimitService;
    }

    public static class LoginReq {
        private String username;
        private String password;

        public LoginReq() {}

        public LoginReq(String username, String password) {
            this.username = username;
            this.password = password;
        }

        public String getUsername() { return username; }
        public String getPassword() { return password; }
        public void setUsername(String username) { this.username = username; }
        public void setPassword(String password) { this.password = password; }
    }

    public static class TokenRes {
        private String token;

        public TokenRes() {}

        public TokenRes(String token) {
            this.token = token;
        }

        public String getToken() { return token; }
        public void setToken(String token) { this.token = token; }
    }

    /**
     * Secure login with rate limiting and BCrypt password verification
     * @param req login request
     * @param request HTTP request for client identification
     * @return JWT token or error
     */
    @PostMapping("/login")
    public ResponseEntity<?> login(@Valid @RequestBody LoginReq req, HttpServletRequest request) {
        // Rate limiting to prevent brute force attacks
        String clientId = getClientId(request);
        if (!rateLimitService.isLoginAllowed(clientId)) {
            Map<String, String> error = new HashMap<>();
            error.put("error", "Too many login attempts. Please try again later.");
            return ResponseEntity.status(429).body(error);
        }

        // Find user and verify password with BCrypt
        AppUser user = users.findByUsername(req.getUsername()).orElse(null);
        if (user != null && passwordService.verifyPassword(req.getPassword(), user.getPassword())) {
            Map<String, Object> claims = new HashMap<>();
            claims.put("role", user.getRole());
            claims.put("userId", user.getId()); // Include user ID for ownership checks
            String token = jwt.issue(user.getUsername(), claims);
            return ResponseEntity.ok(new TokenRes(token));
        }
        
        Map<String, String> error = new HashMap<>();
        error.put("error", "Invalid credentials");
        return ResponseEntity.status(401).body(error);
    }

    /**
     * Secure user registration with input validation and BCrypt password hashing
     * Automatically logs in the user and returns JWT token
     * @param registrationDto user registration data
     * @return JWT token and user data or error
     */
    @PostMapping("/register")
    public ResponseEntity<?> register(@Valid @RequestBody UserRegistrationDto registrationDto) {
        // Check if username already exists
        if (users.findByUsername(registrationDto.getUsername()).isPresent()) {
            Map<String, String> error = new HashMap<>();
            error.put("error", "Username already exists");
            return ResponseEntity.status(409).body(error);
        }

        // Check if email already exists
        if (users.findByEmail(registrationDto.getEmail()).isPresent()) {
            Map<String, String> error = new HashMap<>();
            error.put("error", "Email already exists");
            return ResponseEntity.status(409).body(error);
        }

        // Create user with hashed password and default role
        AppUser user = AppUser.builder()
                .username(registrationDto.getUsername())
                .password(passwordService.hashPassword(registrationDto.getPassword()))
                .email(registrationDto.getEmail())
                .role("USER") // Default role, not settable by client
                .isAdmin(false) // Default admin status, not settable by client
                .build();

        AppUser savedUser = users.save(user);
        
        // Generate JWT token for the newly registered user
        Map<String, Object> claims = new HashMap<>();
        claims.put("role", savedUser.getRole());
        claims.put("userId", savedUser.getId());
        String token = jwt.issue(savedUser.getUsername(), claims);
        
        // Return token and user data without sensitive information
        Map<String, Object> response = new HashMap<>();
        response.put("token", token);
        response.put("user", Map.of(
            "id", savedUser.getId(),
            "username", savedUser.getUsername(),
            "email", savedUser.getEmail()
        ));
        
        return ResponseEntity.status(201).body(response);
    }

    /**
     * Get client identifier for rate limiting
     * @param request HTTP request
     * @return client identifier (IP address or user ID)
     */
    private String getClientId(HttpServletRequest request) {
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isEmpty()) {
            return xForwardedFor.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}