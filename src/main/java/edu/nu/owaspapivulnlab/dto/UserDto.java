package edu.nu.owaspapivulnlab.dto;

/**
 * DTO for user data exposure control
 * Prevents exposure of sensitive fields like password, role, isAdmin
 */
public class UserDto {
    private Long id;
    private String username;
    private String email;
    
    // Excludes: password, role, isAdmin for security
    
    public UserDto() {}
    
    public UserDto(Long id, String username, String email) {
        this.id = id;
        this.username = username;
        this.email = email;
    }
    
    public static UserDtoBuilder builder() {
        return new UserDtoBuilder();
    }
    
    public static class UserDtoBuilder {
        private Long id;
        private String username;
        private String email;
        
        public UserDtoBuilder id(Long id) {
            this.id = id;
            return this;
        }
        
        public UserDtoBuilder username(String username) {
            this.username = username;
            return this;
        }
        
        public UserDtoBuilder email(String email) {
            this.email = email;
            return this;
        }
        
        public UserDto build() {
            return new UserDto(id, username, email);
        }
    }
    
    // Getters and setters
    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    
    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }
    
    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
}
