package edu.nu.owaspapivulnlab.config;

import edu.nu.owaspapivulnlab.service.JwtService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.filter.OncePerRequestFilter;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;

import java.io.IOException;
import java.util.Collections;

/**
 * Secure configuration with proper access control and JWT validation
 * Removes vulnerabilities from API1, API2, API5, API7, and API8
 */
@Configuration
public class SecurityConfig {

    private final JwtService jwtService;

    public SecurityConfig(JwtService jwtService) {
        this.jwtService = jwtService;
    }

    /**
     * Secure filter chain with proper access control
     * - Removes permitAll from /api/** endpoints
     * - Requires authentication for all sensitive endpoints
     * - Enforces role-based access control
     */
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.csrf(csrf -> csrf.disable()); // APIs typically stateless
        http.sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS));

        http.authorizeHttpRequests(reg -> reg
                // Only allow unauthenticated access to login and H2 console
                .requestMatchers("/api/auth/login", "/api/auth/register", "/h2-console/**").permitAll()
                // Admin endpoints require ADMIN role
                .requestMatchers("/api/admin/**").hasRole("ADMIN")
                // All other API endpoints require authentication
                .requestMatchers("/api/**").authenticated()
                .anyRequest().authenticated()
        );

        http.headers(h -> h.frameOptions(f -> f.disable())); // allow H2 console

        http.addFilterBefore(new SecureJwtFilter(jwtService), org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    /**
     * Secure JWT filter with proper validation
     * - Validates issuer and audience
     * - Handles errors properly
     * - Sets authentication context correctly
     */
    static class SecureJwtFilter extends OncePerRequestFilter {
        private final JwtService jwtService;
        
        SecureJwtFilter(JwtService jwtService) { 
            this.jwtService = jwtService; 
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws ServletException, IOException {
            String auth = request.getHeader("Authorization");
            if (auth != null && auth.startsWith("Bearer ")) {
                String token = auth.substring(7);
                try {
                    // Use secure JWT service with proper validation
                    Claims claims = jwtService.parseToken(token);
                    String user = claims.getSubject();
                    String role = (String) claims.get("role");
                    
                    // Create authentication token with proper authorities
                    UsernamePasswordAuthenticationToken authn = new UsernamePasswordAuthenticationToken(
                        user, 
                        null,
                        role != null ? Collections.singletonList(new SimpleGrantedAuthority("ROLE_" + role)) : Collections.emptyList()
                    );
                    SecurityContextHolder.getContext().setAuthentication(authn);
                } catch (JwtException e) {
                    // Log the error for security monitoring
                    logger.warn("Invalid JWT token: " + e.getMessage());
                    // Continue without authentication - let Spring Security handle it
                }
            }
            chain.doFilter(request, response);
        }
    }
}
