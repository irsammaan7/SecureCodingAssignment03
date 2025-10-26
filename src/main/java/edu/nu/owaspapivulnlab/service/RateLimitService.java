package edu.nu.owaspapivulnlab.service;

import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.Bucket4j;
import io.github.bucket4j.Refill;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Rate limiting service to prevent abuse and brute-force attacks
 * Uses Bucket4j for token bucket algorithm implementation
 */
@Service
public class RateLimitService {
    
    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();
    
    // Rate limits for different endpoints
    private static final int LOGIN_ATTEMPTS_PER_MINUTE = 5;
    private static final int TRANSFER_ATTEMPTS_PER_MINUTE = 10;
    private static final int GENERAL_API_CALLS_PER_MINUTE = 100;
    
    /**
     * Check if request is allowed for login attempts
     * @param clientId unique identifier for the client (IP address or user ID)
     * @return true if request is allowed, false if rate limited
     */
    public boolean isLoginAllowed(String clientId) {
        return isAllowed(clientId + ":login", LOGIN_ATTEMPTS_PER_MINUTE);
    }
    
    /**
     * Check if request is allowed for transfer operations
     * @param clientId unique identifier for the client
     * @return true if request is allowed, false if rate limited
     */
    public boolean isTransferAllowed(String clientId) {
        return isAllowed(clientId + ":transfer", TRANSFER_ATTEMPTS_PER_MINUTE);
    }
    
    /**
     * Check if request is allowed for general API calls
     * @param clientId unique identifier for the client
     * @return true if request is allowed, false if rate limited
     */
    public boolean isGeneralApiAllowed(String clientId) {
        return isAllowed(clientId + ":general", GENERAL_API_CALLS_PER_MINUTE);
    }
    
    /**
     * Generic rate limiting check
     * @param key unique key for the rate limit bucket
     * @param requestsPerMinute number of requests allowed per minute
     * @return true if request is allowed, false if rate limited
     */
    private boolean isAllowed(String key, int requestsPerMinute) {
        Bucket bucket = buckets.computeIfAbsent(key, k -> createBucket(requestsPerMinute));
        return bucket.tryConsume(1);
    }
    
    /**
     * Create a new rate limiting bucket
     * @param requestsPerMinute number of requests allowed per minute
     * @return configured bucket
     */
    private Bucket createBucket(int requestsPerMinute) {
        Bandwidth limit = Bandwidth.classic(requestsPerMinute, Refill.intervally(requestsPerMinute, Duration.ofMinutes(1)));
        return Bucket4j.builder()
                .addLimit(limit)
                .build();
    }
}
