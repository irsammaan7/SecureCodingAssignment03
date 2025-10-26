package edu.nu.owaspapivulnlab.web;

import edu.nu.owaspapivulnlab.dto.UserDto;
import edu.nu.owaspapivulnlab.dto.UserRegistrationDto;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;
import edu.nu.owaspapivulnlab.service.PasswordService;
import edu.nu.owaspapivulnlab.service.RateLimitService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Secure user controller with proper access control and data exposure prevention
 * Fixes API1 (BOLA), API3 (Excessive Data Exposure), API5 (Broken Function Level Authorization), 
 * API6 (Mass Assignment), and API9 (Improper Inventory)
 */
@RestController
@RequestMapping("/api/users")
public class UserController {
    private final AppUserRepository users;
    private final PasswordService passwordService;
    private final RateLimitService rateLimitService;

    public UserController(AppUserRepository users, PasswordService passwordService, RateLimitService rateLimitService) {
        this.users = users;
        this.passwordService = passwordService;
        this.rateLimitService = rateLimitService;
    }

    /**
     * Get user profile with ownership enforcement
     * @param id user ID
     * @param auth authentication context
     * @return user profile or error
     */
    @GetMapping("/{id}")
    public ResponseEntity<?> get(@PathVariable Long id, Authentication auth) {
        Long currentUserId = getUserIdFromAuth(auth);
        if (currentUserId == null) {
            return ResponseEntity.status(401).body(Map.of("error", "Authentication required"));
        }

        // Users can only access their own profile
        if (!currentUserId.equals(id)) {
            return ResponseEntity.status(403).body(Map.of("error", "Access denied"));
        }

        AppUser user = users.findById(id).orElse(null);
        if (user == null) {
            return ResponseEntity.status(404).body(Map.of("error", "User not found"));
        }

        // Return user data without sensitive information
        UserDto userDto = UserDto.builder()
                .id(user.getId())
                .username(user.getUsername())
                .email(user.getEmail())
                .build();

        return ResponseEntity.ok(userDto);
    }

    /**
     * Create user with proper validation and no mass assignment
     * @param registrationDto user registration data
     * @return created user or error
     */
    @PostMapping
    public ResponseEntity<?> create(@Valid @RequestBody UserRegistrationDto registrationDto) {
        // Check if username already exists
        if (users.findByUsername(registrationDto.getUsername()).isPresent()) {
            return ResponseEntity.status(409).body(Map.of("error", "Username already exists"));
        }

        // Check if email already exists
        if (users.findByUsername(registrationDto.getEmail()).isPresent()) {
            return ResponseEntity.status(409).body(Map.of("error", "Email already exists"));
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
        
        // Return user data without sensitive information
        UserDto userDto = UserDto.builder()
                .id(savedUser.getId())
                .username(savedUser.getUsername())
                .email(savedUser.getEmail())
                .build();

        return ResponseEntity.status(201).body(userDto);
    }

    /**
     * Secure user search with input validation and rate limiting
     * @param q search query
     * @param auth authentication context
     * @param request HTTP request for rate limiting
     * @return search results
     */
    @GetMapping("/search")
    public ResponseEntity<?> search(@RequestParam("q") String q, Authentication auth, HttpServletRequest request) {
        // Rate limiting to prevent abuse
        String clientId = getClientId(request);
        if (!rateLimitService.isGeneralApiAllowed(clientId)) {
            return ResponseEntity.status(429).body(Map.of("error", "Too many requests. Please try again later."));
        }

        if (auth == null) {
            return ResponseEntity.status(401).body(Map.of("error", "Authentication required"));
        }

        // Input validation - prevent injection-like attacks
        if (q == null || q.trim().isEmpty() || q.length() < 2) {
            return ResponseEntity.status(400).body(Map.of("error", "Search query must be at least 2 characters"));
        }

        // Prevent SQL injection by limiting query length and characters
        if (q.length() > 50 || !q.matches("^[a-zA-Z0-9@._-]+$")) {
            return ResponseEntity.status(400).body(Map.of("error", "Invalid search query"));
        }

        List<AppUser> searchResults = users.search(q);
        
        // Return only safe user data
        List<UserDto> userDtos = searchResults.stream()
                .map(user -> UserDto.builder()
                        .id(user.getId())
                        .username(user.getUsername())
                        .email(user.getEmail())
                        .build())
                .collect(Collectors.toList());

        return ResponseEntity.ok(userDtos);
    }

    /**
     * Get current user's profile
     * @param auth authentication context
     * @return current user profile
     */
    @GetMapping("/me")
    public ResponseEntity<?> me(Authentication auth) {
        if (auth == null) {
            return ResponseEntity.status(401).body(Map.of("error", "Authentication required"));
        }

        AppUser user = users.findByUsername(auth.getName()).orElse(null);
        if (user == null) {
            return ResponseEntity.status(404).body(Map.of("error", "User not found"));
        }

        UserDto userDto = UserDto.builder()
                .id(user.getId())
                .username(user.getUsername())
                .email(user.getEmail())
                .build();

        return ResponseEntity.ok(userDto);
    }

    /**
     * Delete user with proper authorization
     * @param id user ID
     * @param auth authentication context
     * @return deletion result
     */
    @DeleteMapping("/{id}")
public ResponseEntity<?> delete(@PathVariable("id") Long id, Authentication auth) {
        Long currentUserId = getUserIdFromAuth(auth);
        if (currentUserId == null) {
            return ResponseEntity.status(401).body(Map.of("error", "Authentication required"));
        }

        // Users can only delete their own account
        if (!currentUserId.equals(id)) {
            return ResponseEntity.status(403).body(Map.of("error", "Access denied"));
        }

        AppUser user = users.findById(id).orElse(null);
        if (user == null) {
            return ResponseEntity.status(404).body(Map.of("error", "User not found"));
        }

        users.deleteById(id);
        return ResponseEntity.ok(Map.of("status", "deleted"));
    }

    /**
     * Get user ID from authentication context
     * @param auth authentication context
     * @return user ID or null if not authenticated
     */
    private Long getUserIdFromAuth(Authentication auth) {
        if (auth == null || auth.getPrincipal() == null) {
            return null;
        }
        
        // Extract user ID from JWT claims
        if (auth.getDetails() instanceof Map) {
            Map<?, ?> details = (Map<?, ?>) auth.getDetails();
            Object userId = details.get("userId");
            if (userId instanceof Long) {
                return (Long) userId;
            }
        }
        
        // Fallback: get user by username
        String username = auth.getName();
        AppUser user = users.findByUsername(username).orElse(null);
        return user != null ? user.getId() : null;
    }

    /**
     * Get client identifier for rate limiting
     * @param request HTTP request
     * @return client identifier
     */
    private String getClientId(HttpServletRequest request) {
        String xForwardedFor = request.getHeader("X-Forwarded-For");
        if (xForwardedFor != null && !xForwardedFor.isEmpty()) {
            return xForwardedFor.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}
