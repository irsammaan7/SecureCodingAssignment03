package edu.nu.owaspapivulnlab.web;

import edu.nu.owaspapivulnlab.dto.AccountDto;
import edu.nu.owaspapivulnlab.dto.TransferDto;
import edu.nu.owaspapivulnlab.model.Account;
import edu.nu.owaspapivulnlab.model.AppUser;
import edu.nu.owaspapivulnlab.repo.AccountRepository;
import edu.nu.owaspapivulnlab.repo.AppUserRepository;
import edu.nu.owaspapivulnlab.service.RateLimitService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Secure account controller with ownership enforcement and rate limiting
 * Fixes API1 (BOLA), API4 (Unrestricted Resource Consumption), and API3 (Excessive Data Exposure)
 */
@RestController
@RequestMapping("/api/accounts")
public class AccountController {

    private final AccountRepository accounts;
    private final AppUserRepository users;
    private final RateLimitService rateLimitService;

    public AccountController(AccountRepository accounts, AppUserRepository users, RateLimitService rateLimitService) {
        this.accounts = accounts;
        this.users = users;
        this.rateLimitService = rateLimitService;
    }

    /**
     * Get account balance with ownership enforcement
     * @param id account ID
     * @param auth authentication context
     * @return account balance
     */
    @GetMapping("/{id}/balance")
    public ResponseEntity<?> balance(@PathVariable("id") Long id, Authentication auth){
        Long userId = getUserIdFromAuth(auth);
        if (userId == null) {
            return ResponseEntity.status(401).body(Map.of("error", "Authentication required"));
        }

        Account account = accounts.findById(id).orElse(null);
        if (account == null) {
            return ResponseEntity.status(404).body(Map.of("error", "Account not found"));
        }

        // Enforce ownership - user can only access their own accounts
        if (!account.getOwnerUserId().equals(userId)) {
            return ResponseEntity.status(403).body(Map.of("error", "Access denied"));
        }

        return ResponseEntity.ok(Map.of("balance", account.getBalance()));
    }

    /**
     * Secure transfer with ownership enforcement, rate limiting, and input validation
     * @param id account ID
     * @param transferDto transfer details
     * @param auth authentication context
     * @param request HTTP request for rate limiting
     * @return transfer result
     */
    @PostMapping("/{id}/transfer")
    public ResponseEntity<?> transfer(@PathVariable("id") Long id,
                                  @Valid @RequestBody TransferDto transferDto,
                                  Authentication auth,
                                  HttpServletRequest request) {
        // Rate limiting to prevent abuse
        String clientId = getClientId(request);
        if (!rateLimitService.isTransferAllowed(clientId)) {
            return ResponseEntity.status(429).body(Map.of("error", "Too many transfer attempts. Please try again later."));
        }

        Long userId = getUserIdFromAuth(auth);
        if (userId == null) {
            return ResponseEntity.status(401).body(Map.of("error", "Authentication required"));
        }

        Account account = accounts.findById(id).orElse(null);
        if (account == null) {
            return ResponseEntity.status(404).body(Map.of("error", "Account not found"));
        }

        // Enforce ownership - user can only transfer from their own accounts
        if (!account.getOwnerUserId().equals(userId)) {
            return ResponseEntity.status(403).body(Map.of("error", "Access denied"));
        }

        // Input validation - prevent negative amounts and excessive transfers
        if (transferDto.getAmount() <= 0) {
            return ResponseEntity.status(400).body(Map.of("error", "Transfer amount must be positive"));
        }

        if (transferDto.getAmount() > 10000) { // Reasonable limit
            return ResponseEntity.status(400).body(Map.of("error", "Transfer amount exceeds maximum limit"));
        }

        if (account.getBalance() < transferDto.getAmount()) {
            return ResponseEntity.status(400).body(Map.of("error", "Insufficient funds"));
        }

        // Perform transfer
        account.setBalance(account.getBalance() - transferDto.getAmount());
        accounts.save(account);

        Map<String, Object> response = new HashMap<>();
        response.put("status", "success");
        response.put("remaining", account.getBalance());
        response.put("transferred", transferDto.getAmount());
        return ResponseEntity.ok(response);
    }

    /**
     * Get user's own accounts with data exposure control
     * @param auth authentication context
     * @return list of user's accounts (without sensitive data)
     */
    @GetMapping("/mine")
    public ResponseEntity<?> mine(Authentication auth) {
        Long userId = getUserIdFromAuth(auth);
        if (userId == null) {
            return ResponseEntity.status(401).body(Map.of("error", "Authentication required"));
        }

        List<Account> userAccounts = accounts.findByOwnerUserId(userId);
        List<AccountDto> accountDtos = userAccounts.stream()
                .map(account -> AccountDto.builder()
                        .id(account.getId())
                        .iban(account.getIban())
                        .balance(account.getBalance())
                        .build())
                .collect(Collectors.toList());

        return ResponseEntity.ok(accountDtos);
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
