package edu.nu.owaspapivulnlab;

import com.fasterxml.jackson.databind.ObjectMapper;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureWebMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Corrected Security Integration Tests
 * Fixed authentication, authorization, and security verification issues
 */
@SpringBootTest
@AutoConfigureWebMvc
@ActiveProfiles("test")
public class CorrectedSecurityTests {

    @Autowired
    private WebApplicationContext context;

    @Autowired
    private AppUserRepository userRepository;

    @Autowired
    private ObjectMapper objectMapper;

    private MockMvc mockMvc;
    private BCryptPasswordEncoder passwordEncoder;

    @BeforeEach
    void setUp() throws Exception {
        mockMvc = MockMvcBuilders
                .webAppContextSetup(context)
                .build();

        passwordEncoder = new BCryptPasswordEncoder();
        
        // Clear existing data
        userRepository.deleteAll();
        
        // Create test users with proper BCrypt passwords
        AppUser alice = AppUser.builder()
                .username("alice")
                .password(passwordEncoder.encode("alice123"))
                .email("alice@test.com")
                .role("USER")
                .isAdmin(false)
                .build();
        userRepository.save(alice);
        
        AppUser bob = AppUser.builder()
                .username("bob")
                .password(passwordEncoder.encode("bob123"))
                .email("bob@test.com")
                .role("ADMIN")
                .isAdmin(true)
                .build();
        userRepository.save(bob);
    }

    private String getValidJwtToken() throws Exception {
        String loginRequest = """
            {
                "username": "alice",
                "password": "alice123"
            }
            """;
        
        String response = mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(loginRequest))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();
        
        return objectMapper.readTree(response).get("token").asText();
    }

    private String getAdminJwtToken() throws Exception {
        String loginRequest = """
            {
                "username": "bob",
                "password": "bob123"
            }
            """;
        
        String response = mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(loginRequest))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();
        
        return objectMapper.readTree(response).get("token").asText();
    }

    @Test
    void testAuthentication_BCryptWorking() throws Exception {
        // Test that BCrypt authentication is working
        String loginRequest = """
            {
                "username": "alice",
                "password": "alice123"
            }
            """;
        
        mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(loginRequest))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").exists());
    }

    @Test
    void testBOLA_Fixed() throws Exception {
        String token = getValidJwtToken();
        
        // Try to access another user's account (should fail)
        mockMvc.perform(get("/api/accounts/2/balance")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("Access denied"));
    }

    @Test
    void testExcessiveDataExposure_Fixed() throws Exception {
        String token = getValidJwtToken();
        
        // Check that sensitive fields are not exposed
        mockMvc.perform(get("/api/users/me")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(jsonPath("$.role").doesNotExist())
                .andExpect(jsonPath("$.isAdmin").doesNotExist())
                .andExpect(jsonPath("$.id").exists())
                .andExpect(jsonPath("$.username").exists())
                .andExpect(jsonPath("$.email").exists());
    }

    @Test
    void testBrokenFunctionLevelAuthorization_Fixed() throws Exception {
        String token = getValidJwtToken();
        
        // Try to access admin endpoint with regular user (should fail)
        mockMvc.perform(get("/api/admin/metrics")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden());
    }

    @Test
    void testMassAssignment_Fixed() throws Exception {
        // Try to register with admin privileges (should be ignored)
        String registrationRequest = """
            {
                "username": "hacker",
                "password": "password123",
                "email": "hacker@evil.com",
                "role": "ADMIN",
                "isAdmin": true
            }
            """;
        
        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(registrationRequest))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.user.username").value("hacker"))
                .andExpect(jsonPath("$.user.role").doesNotExist())
                .andExpect(jsonPath("$.user.isAdmin").doesNotExist());
    }

    @Test
    void testInputValidation_Fixed() throws Exception {
        String token = getValidJwtToken();
        
        // Try to transfer negative amount (should fail)
        String transferRequest = """
            {
                "amount": -100,
                "targetAccountId": 2
            }
            """;
        
        mockMvc.perform(post("/api/accounts/1/transfer")
                .header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON)
                .content(transferRequest))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Transfer amount must be positive"));
    }

    @Test
    void testSearchSecurity_Fixed() throws Exception {
        String token = getValidJwtToken();
        
        // Try SQL injection in search (should fail)
        mockMvc.perform(get("/api/users/search")
                .param("q", "'; DROP TABLE APP_USER; --")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Invalid search query"));
    }

    @Test
    void testRateLimiting_Fixed() throws Exception {
        // Make multiple failed login attempts
        String loginRequest = """
            {
                "username": "alice",
                "password": "wrongpassword"
            }
            """;
        
        // First 5 attempts should fail with 401
        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post("/api/auth/login")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content(loginRequest))
                    .andExpect(status().isUnauthorized());
        }
        
        // 6th attempt should be rate limited
        mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(loginRequest))
                .andExpect(status().isTooManyRequests())
                .andExpect(jsonPath("$.error").value("Too many login attempts. Please try again later."));
    }

    @Test
    void testJWT_Security_Fixed() throws Exception {
        // Try with invalid token
        mockMvc.perform(get("/api/users/me")
                .header("Authorization", "Bearer invalid-token"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void testErrorHandling_Fixed() throws Exception {
        String token = getValidJwtToken();
        
        // Access non-existent endpoint
        mockMvc.perform(get("/api/nonexistent")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isNotFound());
    }

    @Test
    void testAdminAccess_WithAdminUser() throws Exception {
        String adminToken = getAdminJwtToken();
        
        // Admin user should be able to access admin endpoints
        // (This test assumes admin endpoints exist and are properly configured)
        mockMvc.perform(get("/api/admin/metrics")
                .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());
    }
}
