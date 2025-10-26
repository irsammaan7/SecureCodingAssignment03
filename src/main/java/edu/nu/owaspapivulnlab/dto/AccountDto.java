package edu.nu.owaspapivulnlab.dto;

/**
 * DTO for account data exposure control
 * Prevents exposure of sensitive account information
 */
public class AccountDto {
    private Long id;
    private String iban;
    private Double balance;
    
    // Excludes: ownerUserId for security
    
    public AccountDto() {}
    
    public AccountDto(Long id, String iban, Double balance) {
        this.id = id;
        this.iban = iban;
        this.balance = balance;
    }
    
    public static AccountDtoBuilder builder() {
        return new AccountDtoBuilder();
    }
    
    public static class AccountDtoBuilder {
        private Long id;
        private String iban;
        private Double balance;
        
        public AccountDtoBuilder id(Long id) {
            this.id = id;
            return this;
        }
        
        public AccountDtoBuilder iban(String iban) {
            this.iban = iban;
            return this;
        }
        
        public AccountDtoBuilder balance(Double balance) {
            this.balance = balance;
            return this;
        }
        
        public AccountDto build() {
            return new AccountDto(id, iban, balance);
        }
    }
    
    // Getters and setters
    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    
    public String getIban() { return iban; }
    public void setIban(String iban) { this.iban = iban; }
    
    public Double getBalance() { return balance; }
    public void setBalance(Double balance) { this.balance = balance; }
}
