# Manual Security Verification Guide

## Prerequisites
- Application running on `http://localhost:8080`
- Terminal/Command prompt for curl commands
- Browser for H2 Console access

---

## 1. API1: Broken Object Level Authorization (BOLA) - FIXED ✅

### **Test: Access Other User's Account**
```bash
# Step 1: Login as alice and get token
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"alice123"}'

# Copy the token from response, then:
# Step 2: Try to access bob's account (ID=2) with alice's token
curl -X GET http://localhost:8080/api/accounts/2/balance \
  -H "Authorization: Bearer YOUR_ALICE_TOKEN"

# Expected Result: 403 Forbidden - "Access denied"
# This proves BOLA is FIXED - users can only access their own accounts
```

### **Test: Access Own Account (Should Work)**
```bash
# Step 1: Get alice's account ID first
curl -X GET http://localhost:8080/api/accounts/mine \
  -H "Authorization: Bearer YOUR_ALICE_TOKEN"

# Step 2: Access alice's own account
curl -X GET http://localhost:8080/api/accounts/1/balance \
  -H "Authorization: Bearer YOUR_ALICE_TOKEN"

# Expected Result: 200 OK with balance
```

---

## 2. API2: Broken Authentication - FIXED ✅

### **Test: BCrypt Password Hashing**
```bash
# Step 1: Check H2 Console to see hashed passwords
# Go to: http://localhost:8080/h2-console
# JDBC URL: jdbc:h2:mem:apilab
# Username: sa
# Password: (leave empty)
# Run: SELECT username, password FROM APP_USER;

# Expected Result: Passwords should start with $2a$ (BCrypt format)
# NOT plaintext like "alice123"
```

### **Test: Rate Limiting on Login**
```bash
# Step 1: Make multiple failed login attempts
for i in {1..6}; do
  curl -X POST http://localhost:8080/api/auth/login \
    -H "Content-Type: application/json" \
    -d '{"username":"alice","password":"wrongpassword"}'
  echo "Attempt $i"
done

# Expected Result: After 5 attempts, you should get:
# {"error":"Too many login attempts. Please try again later."}
# Status: 429 Too Many Requests
```

### **Test: Successful Login with BCrypt**
```bash
# Step 1: Login with correct credentials
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"alice123"}'

# Expected Result: 200 OK with JWT token
# Token should be valid and contain user claims
```

---

## 3. API3: Excessive Data Exposure - FIXED ✅

### **Test: User Profile Data Exposure**
```bash
# Step 1: Login and get token
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"alice123"}'

# Step 2: Get user profile
curl -X GET http://localhost:8080/api/users/me \
  -H "Authorization: Bearer YOUR_TOKEN"

# Expected Result: Should ONLY contain:
# {
#   "id": 1,
#   "username": "alice", 
#   "email": "alice@cydea.tech"
# }
# 
# Should NOT contain: password, role, isAdmin
```

### **Test: Account Data Exposure**
```bash
# Step 1: Get user's accounts
curl -X GET http://localhost:8080/api/accounts/mine \
  -H "Authorization: Bearer YOUR_TOKEN"

# Expected Result: Should ONLY contain:
# [
#   {
#     "id": 1,
#     "iban": "PK00-ALICE",
#     "balance": 1000.0
#   }
# ]
# 
# Should NOT contain: ownerUserId
```

---

## 4. API4: Unrestricted Resource Consumption - FIXED ✅

### **Test: Rate Limiting on Transfers**
```bash
# Step 1: Login and get token
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"alice123"}'

# Step 2: Make multiple transfer attempts quickly
for i in {1..12}; do
  curl -X POST http://localhost:8080/api/accounts/1/transfer \
    -H "Authorization: Bearer YOUR_TOKEN" \
    -H "Content-Type: application/json" \
    -d '{"amount": 10, "targetAccountId": 2}'
  echo "Transfer attempt $i"
done

# Expected Result: After 10 attempts, you should get:
# {"error":"Too many transfer attempts. Please try again later."}
# Status: 429 Too Many Requests
```

### **Test: Rate Limiting on General API**
```bash
# Step 1: Make many search requests quickly
for i in {1..105}; do
  curl -X GET "http://localhost:8080/api/users/search?q=alice" \
    -H "Authorization: Bearer YOUR_TOKEN"
  echo "Search attempt $i"
done

# Expected Result: After 100 requests, you should get:
# {"error":"Too many requests. Please try again later."}
# Status: 429 Too Many Requests
```

---

## 5. API5: Broken Function Level Authorization - FIXED ✅

### **Test: Admin Endpoint Access**
```bash
# Step 1: Login as regular user (alice)
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"alice123"}'

# Step 2: Try to access admin endpoint
curl -X GET http://localhost:8080/api/admin/metrics \
  -H "Authorization: Bearer YOUR_ALICE_TOKEN"

# Expected Result: 403 Forbidden - "Access denied"
# Regular users cannot access admin endpoints
```

### **Test: User Deletion Authorization**
```bash
# Step 1: Login as alice
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"alice123"}'

# Step 2: Try to delete another user (bob - ID=2)
curl -X DELETE http://localhost:8080/api/users/2 \
  -H "Authorization: Bearer YOUR_ALICE_TOKEN"

# Expected Result: 403 Forbidden - "Access denied"
# Users can only delete their own account
```

### **Test: Own Account Deletion (Should Work)**
```bash
# Step 1: Login as alice
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"alice123"}'

# Step 2: Delete own account
curl -X DELETE http://localhost:8080/api/users/1 \
  -H "Authorization: Bearer YOUR_ALICE_TOKEN"

# Expected Result: 200 OK - "deleted"
# Users can delete their own account
```

---

## 6. API6: Mass Assignment - FIXED ✅

### **Test: User Registration with Sensitive Fields**
```bash
# Step 1: Try to register with role and isAdmin fields
curl -X POST http://localhost:8080/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "username": "hacker",
    "password": "password123",
    "email": "hacker@evil.com",
    "role": "ADMIN",
    "isAdmin": true
  }'

# Step 2: Check if user was created with admin privileges
curl -X GET http://localhost:8080/api/users/me \
  -H "Authorization: Bearer TOKEN_FROM_REGISTRATION"

# Expected Result: 
# - User created successfully
# - But role should be "USER" and isAdmin should be false
# - Sensitive fields ignored during registration
```

### **Test: Direct Entity Creation (Should Fail)**
```bash
# Step 1: Try to create user with direct entity binding
curl -X POST http://localhost:8080/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "username": "hacker2",
    "password": "password123", 
    "email": "hacker2@evil.com",
    "role": "ADMIN",
    "isAdmin": true
  }'

# Expected Result: User created with default role "USER" and isAdmin=false
# Server-side validation prevents mass assignment
```

---

## 7. API7: Security Misconfiguration - FIXED ✅

### **Test: Unauthenticated Access to Protected Endpoints**
```bash
# Step 1: Try to access protected endpoint without token
curl -X GET http://localhost:8080/api/accounts/mine

# Expected Result: 401 Unauthorized
# No more permitAll on /api/** endpoints
```

### **Test: Error Message Security**
```bash
# Step 1: Trigger an error (access non-existent account)
curl -X GET http://localhost:8080/api/accounts/999/balance \
  -H "Authorization: Bearer YOUR_TOKEN"

# Expected Result: Generic error message:
# {"error":"Account not found"}
# 
# Should NOT expose:
# - Stack traces
# - Internal error details
# - Database information
```

### **Test: H2 Console Access (Should Work)**
```bash
# Step 1: Access H2 Console
# Go to: http://localhost:8080/h2-console
# Should work without authentication (for development)
```

---

## 8. API8: Weak Authentication / JWT Issues - FIXED ✅

### **Test: JWT Token Validation**
```bash
# Step 1: Login and get token
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"alice123"}'

# Step 2: Decode JWT token (use jwt.io or online decoder)
# Check token contents - should have:
# - Short expiration time (15 minutes)
# - Issuer: "owasp-api-lab"
# - Audience: "api-users"
# - Strong signature
```

### **Test: Invalid JWT Token**
```bash
# Step 1: Use invalid/malformed token
curl -X GET http://localhost:8080/api/users/me \
  -H "Authorization: Bearer invalid-token"

# Expected Result: 401 Unauthorized
# Invalid tokens should be rejected
```

### **Test: Expired Token (Wait 15+ minutes)**
```bash
# Step 1: Wait 15+ minutes after getting token
# Step 2: Try to use expired token
curl -X GET http://localhost:8080/api/users/me \
  -H "Authorization: Bearer EXPIRED_TOKEN"

# Expected Result: 401 Unauthorized
# Expired tokens should be rejected
```

---

## 9. API9: Improper Inventory / Injection-like Search - FIXED ✅

### **Test: Input Validation on Search**
```bash
# Step 1: Login and get token
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"alice123"}'

# Step 2: Try SQL injection in search
curl -X GET "http://localhost:8080/api/users/search?q='; DROP TABLE APP_USER; --" \
  -H "Authorization: Bearer YOUR_TOKEN"

# Expected Result: 400 Bad Request
# SQL injection attempts should be blocked
```

### **Test: Search Query Length Validation**
```bash
# Step 1: Try very long search query
curl -X GET "http://localhost:8080/api/users/search?q=verylongquerythatexceedsfiftycharacterslimit" \
  -H "Authorization: Bearer YOUR_TOKEN"

# Expected Result: 400 Bad Request - "Invalid search query"
# Long queries should be rejected
```

### **Test: Special Characters in Search**
```bash
# Step 1: Try search with special characters
curl -X GET "http://localhost:8080/api/users/search?q=<script>alert('xss')</script>" \
  -H "Authorization: Bearer YOUR_TOKEN"

# Expected Result: 400 Bad Request - "Invalid search query"
# Special characters should be rejected
```

### **Test: Valid Search (Should Work)**
```bash
# Step 1: Valid search query
curl -X GET "http://localhost:8080/api/users/search?q=alice" \
  -H "Authorization: Bearer YOUR_TOKEN"

# Expected Result: 200 OK with search results
# Valid queries should work
```

---

## 10. API10: Unsafe Consumption of APIs - FIXED ✅

### **Test: Error Handling Security**
```bash
# Step 1: Trigger various errors and check responses

# Authentication error
curl -X GET http://localhost:8080/api/users/me

# Expected Result: Generic error message, no stack traces

# Validation error
curl -X POST http://localhost:8080/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"","password":"","email":"invalid"}'

# Expected Result: Validation errors without internal details

# Server error (access non-existent endpoint)
curl -X GET http://localhost:8080/api/nonexistent

# Expected Result: Generic "Internal server error" message
```

---

## 11. Additional Security Tests

### **Test: Input Validation on Transfers**
```bash
# Step 1: Login and get token
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"alice123"}'

# Step 2: Try negative transfer amount
curl -X POST http://localhost:8080/api/accounts/1/transfer \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"amount": -100, "targetAccountId": 2}'

# Expected Result: 400 Bad Request - "Transfer amount must be positive"

# Step 3: Try excessive transfer amount
curl -X POST http://localhost:8080/api/accounts/1/transfer \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"amount": 50000, "targetAccountId": 2}'

# Expected Result: 400 Bad Request - "Transfer amount exceeds maximum limit"
```

### **Test: User Registration Validation**
```bash
# Step 1: Try registration with invalid data
curl -X POST http://localhost:8080/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "username": "ab",
    "password": "123",
    "email": "invalid-email"
  }'

# Expected Result: 400 Bad Request with validation errors
# Username too short, password too short, invalid email format
```

---

## Verification Checklist

### ✅ **All Tests Should Pass:**

1. **BOLA Fixed**: Cannot access other users' accounts
2. **Authentication Fixed**: BCrypt hashing, rate limiting works
3. **Data Exposure Fixed**: No sensitive fields in responses
4. **Rate Limiting Fixed**: Abuse prevention works
5. **Authorization Fixed**: Role-based access control works
6. **Mass Assignment Fixed**: Cannot set sensitive fields
7. **Security Config Fixed**: Proper access controls
8. **JWT Security Fixed**: Strong tokens with validation
9. **Search Security Fixed**: Input validation prevents injection
10. **Error Handling Fixed**: Secure error messages

### 🔍 **What to Look For:**

- **403 Forbidden** for unauthorized access
- **401 Unauthorized** for authentication failures
- **429 Too Many Requests** for rate limiting
- **400 Bad Request** for validation errors
- **Generic error messages** without internal details
- **No sensitive data** in API responses
- **BCrypt hashed passwords** in database
- **Short JWT token lifetime** (15 minutes)

### 🚨 **Red Flags (Should NOT Happen):**

- Accessing other users' data
- Plaintext passwords in database
- Sensitive fields in API responses
- Stack traces in error messages
- SQL injection in search
- Admin access without proper role
- Mass assignment of sensitive fields

---

## Quick Test Script

Save this as `test_security.sh` and run it:

```bash
#!/bin/bash

echo "🔒 Testing Security Fixes..."

# Get token
TOKEN=$(curl -s -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"alice123"}' | jq -r '.token')

echo "✅ Login successful, token obtained"

# Test BOLA
echo "Testing BOLA fix..."
curl -s -X GET http://localhost:8080/api/accounts/2/balance \
  -H "Authorization: Bearer $TOKEN" | jq

# Test data exposure
echo "Testing data exposure fix..."
curl -s -X GET http://localhost:8080/api/users/me \
  -H "Authorization: Bearer $TOKEN" | jq

# Test rate limiting
echo "Testing rate limiting..."
for i in {1..6}; do
  curl -s -X POST http://localhost:8080/api/auth/login \
    -H "Content-Type: application/json" \
    -d '{"username":"alice","password":"wrong"}' | jq
done

echo "🔒 Security testing complete!"
```

Run with: `chmod +x test_security.sh && ./test_security.sh`
