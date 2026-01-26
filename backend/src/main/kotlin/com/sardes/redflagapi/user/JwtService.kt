package com.sardes.redflagapi.user

import io.jsonwebtoken.Claims
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.security.Keys
import org.springframework.stereotype.Service
import java.util.Base64
import java.util.Date

/**
 * # JWT Service - Token Generation and Validation
 *
 * This service handles all JWT (JSON Web Token) operations for authentication.
 * It's a critical security component that enables stateless authentication.
 *
 * ## What is JWT?
 * JWT is an open standard (RFC 7519) for securely transmitting information between parties as a JSON object.
 * It's digitally signed, so it can be verified and trusted.
 *
 * ## JWT Structure (3 Parts separated by dots):
 * ```
 * xxxxx.yyyyy.zzzzz
 * │     │     │
 * │     │     └─── Signature (verifies the token hasn't been tampered with)
 * │     └───────── Payload (claims/data about the user)
 * └─────────────── Header (algorithm and token type)
 * ```
 *
 * ### Example JWT:
 * ```
 * eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c
 * ```
 *
 * When decoded:
 * - **Header**: {"alg":"HS256","typ":"JWT"}
 * - **Payload**: {"sub":"1234567890","name":"John Doe","iat":1516239022}
 * - **Signature**: Cryptographic hash of header + payload + secret
 *
 * ## Why Use JWT for Authentication?
 * 1. **Stateless**: Server doesn't need to store sessions (scales horizontally)
 * 2. **Self-contained**: Token contains all user info needed for authentication
 * 3. **Cross-domain**: Can be used across multiple services/domains
 * 4. **Mobile-friendly**: Works well with mobile apps (no cookies needed)
 *
 * ## Security Considerations:
 * - JWTs are **signed**, not **encrypted** (anyone can decode and read the payload)
 * - Never store sensitive data (passwords, credit cards) in JWT claims
 * - Always use HTTPS to prevent token interception
 * - Keep expiration times short to limit damage from stolen tokens
 *
 * ## Integration with Spring Security:
 * - This service generates tokens after successful login
 * - JwtAuthenticationFilter uses this service to validate tokens on each request
 * - Valid tokens create an Authentication object in Spring Security context
 *
 * @see JwtAuthenticationFilter Uses parse() to validate incoming tokens
 * @see AuthController Uses generate() to create tokens after login
 */
@Service // Spring annotation: makes this a singleton bean available for dependency injection
class JwtService {

    /*
     * ## Secret Key Configuration
     *
     * CRITICAL SECURITY NOTE:
     * - This hardcoded secret is for DEVELOPMENT ONLY
     * - In production, ALWAYS load from environment variables or secure vaults
     * - Never commit real secrets to version control
     *
     * Production best practices:
     * ```kotlin
     * @Value("\${jwt.secret}")
     * private lateinit var secret: String
     * ```
     * Then set in application.yml or environment:
     * ```
     * export JWT_SECRET=your-base64-encoded-secret
     * ```
     */
    private val secret = "VEhJU19JU19USEVfU0VDUkVUX09GX1RIRV9KV1RfVEhBVF9TSE9VTERfQkVfTE9OR19FTk9VR0hfVE9fQkVfQ09OU0lERVJFRF9TRUNVUkU="

    /*
     * ## Signing Key Generation
     *
     * HMAC (Hash-based Message Authentication Code) requires a secret key.
     * - The same key is used to sign AND verify tokens (symmetric cryptography)
     * - Base64 decoding converts the string secret into raw bytes
     * - Keys.hmacShaKeyFor() creates a SecretKey suitable for HS256 algorithm
     *
     * HS256 = HMAC with SHA-256
     * - Industry standard for JWT signing
     * - Fast and secure for most applications
     * - Alternative: RS256 (asymmetric, uses public/private key pair)
     */
    private val key = Keys.hmacShaKeyFor(Base64.getDecoder().decode(secret))

    /**
     * # Generate JWT Token - Called After Successful Login
     *
     * Creates a digitally signed token containing user identity information.
     * The client stores this token and includes it in subsequent requests.
     *
     * ## Token Lifecycle:
     * 1. User logs in with email/password
     * 2. Server validates credentials
     * 3. This method generates a JWT
     * 4. Client stores token (localStorage, sessionStorage, or memory)
     * 5. Client includes token in Authorization header for protected requests
     * 6. Server validates token on each request (no database lookup needed!)
     *
     * @param user The authenticated user entity containing ID and email
     * @return String A base64-encoded JWT token (e.g., "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...")
     *
     * ## Claims Explained:
     * Claims are statements about the user (key-value pairs in the token payload)
     *
     * Standard claims (defined in JWT spec):
     * - **sub** (subject): Identifies the user (we use user ID)
     * - **iat** (issued at): Timestamp when token was created
     * - **exp** (expiration): When the token expires
     *
     * Custom claims:
     * - **email**: User's email (convenient for debugging, avoid PII in production)
     *
     * ## Token Expiration Strategy:
     * Shorter expiration = more secure (limits window for stolen token abuse)
     * Longer expiration = better UX (users don't need to re-login frequently)
     *
     * Common patterns:
     * - Access token: 15 minutes - 1 hour (this implementation: 1 hour)
     * - Refresh token: 7-30 days (not implemented here, but recommended)
     */
    fun generate(user: UserEntity): String {
        // Current timestamp for 'issued at' claim
        val now = Date()

        /*
         * Token Expiration: 1 hour from now
         * Calculation: now.time (milliseconds) + 60 min * 60 sec * 1000 ms
         *
         * After expiration:
         * - parse() will throw ExpiredJwtException
         * - User must login again to get a new token
         * - This limits the damage if a token is stolen
         */
        val expiration = Date(now.time + 60 * 60 * 1000)

        /*
         * JWT Construction using Builder Pattern
         *
         * Jwts.builder() provides a fluent API for creating tokens
         */
        return Jwts.builder()
            // Subject: Primary identifier for the user (JWT standard claim)
            // We store the user's UUID as a string
            // Later, JwtAuthenticationFilter extracts this to identify the user
            .setSubject(user.id.toString())

            // Custom claim: Store email for convenience
            // WARNING: Anyone can decode the JWT and read this!
            // Only include data that's okay to be public
            .claim("email", user.email)

            // Issued At: When this token was created (JWT standard claim)
            // Useful for auditing and debugging
            .setIssuedAt(now)

            // Expiration: When this token becomes invalid (JWT standard claim)
            // Most important security claim - prevents old tokens from working forever
            .setExpiration(expiration)

            // Signature: Sign the token with our secret key
            // This creates the third part of the JWT (xxxxx.yyyyy.ZZZZZ)
            // Ensures the token hasn't been tampered with
            // Algorithm: HS256 (HMAC-SHA256)
            .signWith(key)

            // Compact: Serialize to the final JWT string format
            // Converts the token to: header.payload.signature
            .compact()

        /*
         * Example generated token (shortened for readability):
         * eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0LWFiY2QiLCJlbWFpbCI6InVzZXJAZXhhbXBsZS5jb20iLCJpYXQiOjE2MTYxNjE2MTYsImV4cCI6MTYxNjE2NTIxNn0.signature_here
         *
         * Decoded header: {"alg":"HS256"}
         * Decoded payload: {"sub":"1234-abcd","email":"user@example.com","iat":1616161616,"exp":1616165216}
         */
    }

    /**
     * # Parse and Validate JWT Token - Called on Every Protected Request
     *
     * Verifies the token's signature and expiration, then extracts the claims.
     * This is how Spring Security determines if a request is authenticated.
     *
     * ## Validation Steps Performed Automatically:
     * 1. **Signature verification**: Ensures token was created by us and not modified
     *    - Recomputes signature using our secret key
     *    - Compares with the signature in the token
     *    - If different → Token was tampered with → Throw SignatureException
     *
     * 2. **Expiration check**: Ensures token is still valid
     *    - Compares current time with 'exp' claim
     *    - If expired → Throw ExpiredJwtException
     *
     * 3. **Format validation**: Ensures token is well-formed
     *    - Must have three parts separated by dots
     *    - Header and payload must be valid JSON
     *    - If malformed → Throw MalformedJwtException
     *
     * @param token The JWT string from Authorization header (without "Bearer " prefix)
     * @return Claims Object containing all claims from the token payload
     *                Provides access to: subject, email, issuedAt, expiration, etc.
     *
     * @throws io.jsonwebtoken.ExpiredJwtException Token has expired
     * @throws io.jsonwebtoken.SignatureException Signature verification failed (tampered token)
     * @throws io.jsonwebtoken.MalformedJwtException Token format is invalid
     * @throws io.jsonwebtoken.UnsupportedJwtException Token uses unsupported algorithm
     *
     * ## How JwtAuthenticationFilter Uses This:
     * ```kotlin
     * val claims = jwtService.parse(token)
     * val userId = claims.subject  // Extract user ID from 'sub' claim
     * val email = claims["email"]  // Extract custom claim
     * // Create Authentication object with this info
     * ```
     *
     * ## Claims Object Methods:
     * - claims.subject → Get 'sub' claim (user ID)
     * - claims.expiration → Get 'exp' claim as Date
     * - claims.issuedAt → Get 'iat' claim as Date
     * - claims["email"] → Get custom claim by name
     * - claims.get("email", String::class.java) → Type-safe custom claim access
     */
    fun parse(token: String): Claims = Jwts
        // Parser Builder: Creates a JWT parser with our configuration
        .parserBuilder()

        // Set Signing Key: Tell the parser which key to use for verification
        // Must be the SAME key used in generate() for signing
        .setSigningKey(key)

        // Build: Create the configured parser instance
        .build()

        // Parse and Verify: This is where all validation happens
        // parseClaimsJws() validates signature and expiration automatically
        // "Jws" = JSON Web Signature (signed JWT)
        .parseClaimsJws(token)

        // Body: Extract the claims (payload) from the validated token
        // Returns a Claims object with all the claims we set in generate()
        .body

    /*
     * ## Complete Authentication Flow Example:
     *
     * 1. Login (AuthController):
     *    ```
     *    POST /auth/login
     *    Body: {"email":"user@example.com","password":"secret123"}
     *
     *    → UserAuthService validates credentials
     *    → JwtService.generate(user) creates token
     *    → Response: {"token":"eyJhbGciOiJIUzI1NiJ9..."}
     *    ```
     *
     * 2. Client stores token and includes in subsequent requests:
     *    ```
     *    GET /secure/ping
     *    Authorization: Bearer eyJhbGciOiJIUzI1NiJ9...
     *    ```
     *
     * 3. JwtAuthenticationFilter intercepts request:
     *    ```
     *    → Extract token from header
     *    → JwtService.parse(token) validates and extracts claims
     *    → Create Authentication object with user ID from claims.subject
     *    → Store in ReactiveSecurityContextHolder
     *    ```
     *
     * 4. Spring Security authorization check:
     *    ```
     *    → SecurityConfig rules check if "/secure/ping" requires authentication
     *    → Rule: authorize("/secure/ping", authenticated)
     *    → Is there an Authentication in SecurityContext? YES
     *    → Request reaches controller
     *    ```
     *
     * ## Security Best Practices:
     * 1. **Always validate on the server**: Never trust client-side validation
     * 2. **Use HTTPS**: Prevents token interception during transmission
     * 3. **Short expiration**: Limits damage from stolen tokens
     * 4. **Refresh tokens**: Implement refresh token flow for better UX
     * 5. **Secure storage**: Client should store tokens securely (not localStorage in production)
     * 6. **Token revocation**: Consider implementing a blacklist for compromised tokens
     * 7. **Rotate secrets**: Periodically change the signing key
     *
     * ## Common Debugging Tips:
     * - Use jwt.io to decode and inspect tokens
     * - Check token expiration with: claims.expiration
     * - Verify subject matches expected user: claims.subject
     * - Log exceptions to see why validation failed
     */
}
