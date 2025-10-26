package edu.nu.owaspapivulnlab.model;

import jakarta.persistence.*;
import jakarta.validation.constraints.*;

@Entity
public class AppUser {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @NotBlank
    private String username;

    // VULNERABILITY(API3: Excessive Data Exposure): storing plaintext passwords for demo
    // Students should hash with BCrypt and use proper credential storage.
    @NotBlank
    private String password;

    // VULNERABILITY(API6: Mass Assignment): role and isAdmin are bindable via incoming JSON
    private String role;   // e.g., "USER" or "ADMIN"
    private boolean isAdmin;

    @Email
    private String email;
    
    public AppUser() {}
    
    public AppUser(Long id, String username, String password, String role, boolean isAdmin, String email) {
        this.id = id;
        this.username = username;
        this.password = password;
        this.role = role;
        this.isAdmin = isAdmin;
        this.email = email;
    }
    
    public static AppUserBuilder builder() {
        return new AppUserBuilder();
    }
    
    public static class AppUserBuilder {
        private Long id;
        private String username;
        private String password;
        private String role;
        private boolean isAdmin;
        private String email;
        
        public AppUserBuilder id(Long id) {
            this.id = id;
            return this;
        }
        
        public AppUserBuilder username(String username) {
            this.username = username;
            return this;
        }
        
        public AppUserBuilder password(String password) {
            this.password = password;
            return this;
        }
        
        public AppUserBuilder role(String role) {
            this.role = role;
            return this;
        }
        
        public AppUserBuilder isAdmin(boolean isAdmin) {
            this.isAdmin = isAdmin;
            return this;
        }
        
        public AppUserBuilder email(String email) {
            this.email = email;
            return this;
        }
        
        public AppUser build() {
            return new AppUser(id, username, password, role, isAdmin, email);
        }
    }
    
    // Getters and setters
    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    
    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }
    
    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }
    
    public String getRole() { return role; }
    public void setRole(String role) { this.role = role; }
    
    public boolean isAdmin() { return isAdmin; }
    public void setAdmin(boolean isAdmin) { this.isAdmin = isAdmin; }
    
    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
}
