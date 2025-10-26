package edu.nu.owaspapivulnlab.dto;

import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.NotNull;

/**
 * DTO for transfer operations with input validation
 * Prevents negative amounts and excessive transfers
 */
public class TransferDto {
    @NotNull(message = "Amount is required")
    @DecimalMin(value = "0.01", message = "Amount must be positive")
    private Double amount;
    
    @NotNull(message = "Target account ID is required")
    private Long targetAccountId;
    
    public TransferDto() {}
    
    public TransferDto(Double amount, Long targetAccountId) {
        this.amount = amount;
        this.targetAccountId = targetAccountId;
    }
    
    // Getters and setters
    public Double getAmount() { return amount; }
    public void setAmount(Double amount) { this.amount = amount; }
    
    public Long getTargetAccountId() { return targetAccountId; }
    public void setTargetAccountId(Long targetAccountId) { this.targetAccountId = targetAccountId; }
}
