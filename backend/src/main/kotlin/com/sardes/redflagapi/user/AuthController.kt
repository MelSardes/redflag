package com.sardes.redflagapi.user

import org.springframework.validation.annotation.Validated
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

/**
 * # Authentication Controller - Public Endpoints for User Access
 *
 * This controller handles the **public-facing authentication endpoints**.
 * These are the entry points for users to create accounts and login.
 *
 * ## Spring Security Integration:
 * - These endpoints are configured as `permitAll` in SecurityConfig
 * - No JWT token required to access these endpoints (they can't be - users need to login first!)
 * - After successful login, clients receive a JWT to access protected endpoints
 *
 * ## REST Controller Annotations:
 *
 * ### @RestController
 * - Combines @Controller and @ResponseBody
 * - All methods automatically serialize return values to JSON
 * - No need to manually convert objects to JSON responses
 * - Spring handles HTTP request/response mapping
 *
 * ### @RequestMapping("/auth")
 * - Base path for all endpoints in this controller
 * - All methods inherit this prefix
 * - Example: login() maps to POST /auth/login
 *
 * ## Authentication Flow (High-Level):
 * ```
 * 1. Registration: POST /auth/register → Create user account
 * 2. Login: POST /auth/login → Validate credentials → Return JWT
 * 3. Use JWT: Include token in Authorization header for protected endpoints
 * 4. Token Validation: JwtAuthenticationFilter validates on each request
 * ```
 *
 * ## Spring Security Perspective:
 * - This controller is the **authentication** entry point
 * - SecurityConfig handles **authorization** (who can access what)
 * - JwtAuthenticationFilter handles **token validation** on subsequent requests
 *
 * @property userAuthService Service that handles user registration and credential validation
 * @property jwtService Service that generates JWT tokens after successful authentication
 *
 * @see SecurityConfig Configures these endpoints as permitAll
 * @see JwtAuthenticationFilter Validates tokens returned by login()
 * @see UserAuthService Business logic for authentication
 */
@RestController
@RequestMapping("/auth")
class AuthController(
    // Dependency Injection: Spring automatically provides these services
    private val userAuthService: UserAuthService,
    private val jwtService: JwtService
) {

    /**
     * # User Registration Endpoint
     *
     * Creates a new user account in the system. This is a **public endpoint**
     * (no authentication required - users can't login until they have an account!).
     *
     * ## HTTP Details:
     * - Method: POST
     * - Path: /auth/register
     * - Content-Type: application/json
     * - Security: permitAll (configured in SecurityConfig)
     *
     * ## Request Example:
     * ```json
     * POST /auth/register
     * {
     *   "email": "user@example.com",
     *   "password": "SecurePassword123!"
     * }
     * ```
     *
     * ## Response Example (Success):
     * ```json
     * HTTP 200 OK
     * {
     *   "id": "550e8400-e29b-41d4-a716-446655440000",
     *   "email": "user@example.com",
     *   "createdAt": "2024-01-15T10:30:00Z",
     *   "enabled": true
     * }
     * ```
     *
     * ## Spring Security Annotations Explained:
     *
     * ### @PostMapping("/register")
     * - Maps HTTP POST requests to this method
     * - Combined with @RequestMapping("/auth") → Full path: /auth/register
     * - Only accepts POST method (GET, PUT, DELETE will return 405 Method Not Allowed)
     *
     * ### @Validated
     * - Triggers Spring's validation framework
     * - Checks constraints defined in UserRegistrationDto (e.g., @Email, @NotBlank)
     * - If validation fails → Returns 400 Bad Request with error details
     * - Validation happens BEFORE method execution
     *
     * ### @RequestBody
     * - Tells Spring to deserialize the HTTP request body to UserRegistrationDto
     * - Automatically parses JSON → Kotlin object
     * - Content-Type header must be application/json
     *
     * ## Suspend Function (Kotlin Coroutines):
     * - `suspend` means this function can be paused and resumed
     * - Enables non-blocking, reactive programming
     * - Works seamlessly with Spring WebFlux's reactive streams
     * - UserAuthService can perform database operations without blocking threads
     *
     * @param userRegistrationDto Validated user registration data from request body
     * @return UserEntity The created user (password hash is NOT included in response)
     *
     * ## Security Considerations:
     * 1. **Password Security**:
     *    - Password is hashed by UserAuthService using BCrypt
     *    - Never stored in plaintext
     *    - Password hash is never returned in the response
     *
     * 2. **Input Validation**:
     *    - @Validated ensures email format is correct
     *    - Password strength should be validated (add constraints to DTO)
     *    - Consider rate limiting to prevent automated account creation
     *
     * 3. **Email Verification** (Future Enhancement):
     *    - TODO: Send verification email after registration
     *    - Set enabled=false until email is confirmed
     *    - Prevents spam accounts and verifies ownership
     *
     * ## Common Error Responses:
     * - 400 Bad Request: Validation failed (invalid email, weak password)
     * - 409 Conflict: Email already exists (should be handled by service)
     * - 500 Internal Server Error: Database error or unexpected failure
     *
     * @see UserAuthService.registerUser Handles password hashing and user creation
     * @see UserRegistrationDto Contains validation rules for registration data
     */
    @PostMapping("/register")
    suspend fun register(
        @Validated
        @RequestBody
        userRegistrationDto: UserRegistrationDto
    ) = userAuthService.registerUser(userRegistrationDto)
    // TODO: Optionally generate and return a JWT on successful registration
    // This would allow users to be immediately logged in after registration
    // Implementation: val token = jwtService.generate(createdUser)
    //                 return RegistrationResponse(user, token)

    /**
     * # Login Endpoint - Authenticate and Receive JWT
     *
     * Validates user credentials and returns a JWT token for accessing protected endpoints.
     * This is the **core authentication endpoint** in the application.
     *
     * ## HTTP Details:
     * - Method: POST
     * - Path: /auth/login
     * - Content-Type: application/json
     * - Security: permitAll (configured in SecurityConfig)
     *
     * ## Request Example:
     * ```json
     * POST /auth/login
     * {
     *   "email": "user@example.com",
     *   "password": "SecurePassword123!"
     * }
     * ```
     *
     * ## Response Example (Success):
     * ```json
     * HTTP 200 OK
     * {
     *   "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI1NTBlODQwMC1lMjliLTQxZDQtYTcxNi00NDY2NTU0NDAwMDAiLCJlbWFpbCI6InVzZXJAZXhhbXBsZS5jb20iLCJpYXQiOjE2MTYxNjE2MTYsImV4cCI6MTYxNjE2NTIxNn0.signature"
     * }
     * ```
     *
     * ## How Clients Use the Token:
     * ```
     * // 1. Store the token (client-side)
     * localStorage.setItem('jwt', response.token)
     *
     * // 2. Include in subsequent requests
     * fetch('/secure/ping', {
     *   headers: {
     *     'Authorization': `Bearer ${token}`
     *   }
     * })
     * ```
     *
     * ## Method Flow (Step by Step):
     * ```
     * 1. Receive login request with email/password
     *    ↓
     * 2. UserAuthService.authenticate() validates credentials
     *    - Finds user by email in database
     *    - Compares password with stored hash using BCrypt
     *    - Throws BadCredentialsException if invalid
     *    - Checks if account is enabled
     *    ↓
     * 3. JwtService.generate() creates signed token
     *    - Sets subject (user ID) in token claims
     *    - Sets expiration (1 hour from now)
     *    - Signs with secret key
     *    ↓
     * 4. Return LoginResponse with token
     *    - Client receives token
     *    - Client stores and uses for future requests
     * ```
     *
     * @param loginRequest Contains email and password from request body
     * @return LoginResponse Contains the JWT token string
     *
     * ## Spring Security Flow After Login:
     * ```
     * Client stores JWT → Includes in Authorization header → JwtAuthenticationFilter validates
     * → Creates Authentication object → Spring Security grants access
     * ```
     *
     * ## Security Best Practices:
     *
     * ### 1. **Never Log Passwords**
     * - Passwords should never appear in application logs
     * - Use slf4j logging carefully around authentication
     * - Example: log.info("Login attempt for: ${loginRequest.email}") ✓
     *           log.info("Login: $loginRequest") ✗ (would log password)
     *
     * ### 2. **Rate Limiting** (Not Implemented - TODO)
     * - Prevent brute force attacks
     * - Limit login attempts per IP/email
     * - Example: Max 5 failed attempts per 15 minutes
     *
     * ### 3. **Account Lockout** (Not Implemented - TODO)
     * - Temporarily disable accounts after multiple failed attempts
     * - Require email verification to unlock
     *
     * ### 4. **Secure Error Messages**
     * - Don't reveal if email exists or password is wrong
     * - Always return generic "Invalid credentials" message
     * - Prevents user enumeration attacks
     *
     * ### 5. **HTTPS Only**
     * - Passwords and tokens should NEVER be sent over HTTP
     * - Configure Spring Security to enforce HTTPS in production
     * - Use HSTS headers to prevent downgrade attacks
     *
     * ## Common Error Responses:
     * - 400 Bad Request: Missing email or password
     * - 401 Unauthorized: Invalid credentials (BadCredentialsException)
     * - 403 Forbidden: Account disabled (DisabledException)
     * - 500 Internal Server Error: Unexpected failure
     *
     * ## Exception Handling:
     * Spring Security exceptions are handled globally:
     * - BadCredentialsException → 401 Unauthorized
     * - DisabledException → 403 Forbidden
     * - Spring's @ControllerAdvice can customize these responses
     *
     * ## Testing This Endpoint:
     * ```bash
     * # Using curl
     * curl -X POST http://localhost:8080/auth/login \
     *   -H "Content-Type: application/json" \
     *   -d '{"email":"user@example.com","password":"SecurePassword123!"}'
     *
     * # Expected response:
     * {"token":"eyJhbGciOiJIUzI1NiJ9..."}
     * ```
     *
     * @see UserAuthService.authenticate Validates credentials using Spring Security's PasswordEncoder
     * @see JwtService.generate Creates the JWT token with user claims
     * @see JwtAuthenticationFilter Validates the returned token on subsequent requests
     * @see SecurityConfig Configures this endpoint as permitAll
     */
    @PostMapping("/login")
    suspend fun login(
        @RequestBody
        loginRequest: LoginRequest
    ): LoginResponse {
        // Step 1: Validate credentials (throws exception if invalid)
        // UserAuthService uses Spring Security's PasswordEncoder to verify password hash
        val user = userAuthService.authenticate(loginRequest.email, loginRequest.password)

        // Step 2: Generate JWT token with user identity
        // The JWT proves the user's identity on future requests
        // No need to store this token server-side (stateless authentication)
        val token = jwtService.generate(user)

        // Step 3: Return token to client
        // Client will include this in Authorization header: "Bearer <token>"
        return LoginResponse(token)
    }

    /*
     * ## Complete Authentication Journey:
     *
     * 1. **User Registration** (One-time):
     *    POST /auth/register → User account created → Password hashed and stored
     *
     * 2. **User Login** (This endpoint):
     *    POST /auth/login → Credentials validated → JWT token generated → Token returned
     *
     * 3. **Accessing Protected Resources**:
     *    GET /secure/ping
     *    Authorization: Bearer eyJhbGc...
     *    → JwtAuthenticationFilter extracts and validates token
     *    → Creates Authentication object with user ID
     *    → Spring Security checks authorization rules
     *    → Request reaches controller if authorized
     *
     * 4. **Token Expiration**:
     *    After 1 hour → Token expires → Client receives 401 Unauthorized
     *    → Client must call /auth/login again to get new token
     *
     * ## Spring Security Components Working Together:
     * ```
     * AuthController (this file) ← Entry point for authentication
     *     ↓
     * UserAuthService ← Validates credentials with PasswordEncoder
     *     ↓
     * JwtService ← Generates signed JWT token
     *     ↓
     * Client stores token
     *     ↓
     * JwtAuthenticationFilter ← Validates token on each request
     *     ↓
     * SecurityConfig ← Authorizes access based on rules
     *     ↓
     * Controller ← Business logic executes
     * ```
     *
     * ## Learning Resources:
     * - Spring Security Architecture: https://spring.io/guides/topicals/spring-security-architecture
     * - JWT Specification: https://datatracker.ietf.org/doc/html/rfc7519
     * - BCrypt Password Hashing: https://en.wikipedia.org/wiki/Bcrypt
     * - OAuth 2.0 (Advanced): https://oauth.net/2/
     */
}
