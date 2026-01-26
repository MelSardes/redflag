package com.sardes.redflagapi.user

import org.springframework.security.authentication.BadCredentialsException
import org.springframework.security.authentication.DisabledException
import org.springframework.security.core.userdetails.User
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.stereotype.Service
import java.time.Instant
import java.util.UUID

/**
 * # User Authentication Service - Business Logic Layer
 *
 * This service handles the **business logic** for user authentication and registration.
 * It's the bridge between controllers (HTTP layer) and repositories (data layer).
 *
 * ## Spring Security Integration:
 * This service is tightly integrated with Spring Security components:
 * - **PasswordEncoder**: Securely hashes and verifies passwords
 * - **Spring Security Exceptions**: BadCredentialsException, DisabledException
 * - **Authentication Flow**: Validates credentials before JWT generation
 *
 * ## Layered Architecture:
 * ```
 * AuthController (HTTP/REST Layer)
 *      ↓
 * UserAuthService (Business Logic Layer) ← You are here
 *      ↓
 * UserRepository (Data Access Layer)
 *      ↓
 * Database (PostgreSQL)
 * ```
 *
 * ## Why Separate Service Layer?
 * 1. **Separation of Concerns**: Controllers handle HTTP, Services handle business logic
 * 2. **Reusability**: Service methods can be called from multiple controllers or scheduled jobs
 * 3. **Testability**: Easy to unit test without starting the web server
 * 4. **Transaction Management**: Services define transaction boundaries
 *
 * ## Spring Security Best Practices Demonstrated:
 * 1. **Never store plaintext passwords**: Use PasswordEncoder.encode()
 * 2. **Never compare passwords manually**: Use PasswordEncoder.matches()
 * 3. **Use standard exceptions**: BadCredentialsException, DisabledException
 * 4. **Validate account state**: Check if user is enabled before allowing login
 * 5. **Generic error messages**: Don't reveal if email exists or password is wrong
 *
 * @property userRepository R2DBC repository for database operations
 * @property passwordEncoder Spring Security's password hashing interface (BCrypt implementation)
 *
 * @see PasswordEncoder Spring Security abstraction for password hashing
 * @see AuthController Calls these methods to handle login/registration requests
 * @see JwtService Uses the returned UserEntity to generate JWT tokens
 */
@Service // Spring annotation: marks this as a service bean for dependency injection
class UserAuthService(
    // Constructor injection: Spring automatically provides these dependencies
    private val userRepository: UserRepository,
    private val passwordEncoder: PasswordEncoder // Configured in SecurityConfig
) {

    /**
     * # Authenticate User - Validate Credentials
     *
     * Verifies that the provided email and password match a user in the database.
     * This is called by AuthController during login.
     *
     * ## Spring Security Authentication Flow:
     * ```
     * 1. User submits email + password to /auth/login
     * 2. AuthController calls this method
     * 3. This method validates credentials
     * 4. If valid: Return user entity
     * 5. If invalid: Throw BadCredentialsException
     * 6. AuthController catches exception → Returns 401 Unauthorized
     * 7. If successful: JwtService generates token
     * ```
     *
     * ## Method Steps:
     * 1. **Find user by email** (database lookup)
     * 2. **Verify password hash** using Spring Security's PasswordEncoder
     * 3. **Check account status** (enabled/disabled)
     * 4. **Return user entity** if all checks pass
     *
     * @param email User's email address (used as username in this app)
     * @param rawPassword Plain-text password from login request (NEVER store this!)
     * @return UserEntity The authenticated user's data
     *
     * @throws BadCredentialsException Invalid email or password (Spring Security exception)
     * @throws DisabledException Account exists but is disabled (Spring Security exception)
     *
     * ## Password Verification Process:
     * ```
     * User submits: "myPassword123"
     * Database has: "$2a$10$N9qo8uLOickgx2ZMRZoMye..." (BCrypt hash)
     *
     * passwordEncoder.matches("myPassword123", "$2a$10$N9qo8uLOickgx2ZMRZoMye...")
     * ↓
     * BCrypt hashes "myPassword123" with the salt from stored hash
     * ↓
     * Compares new hash with stored hash
     * ↓
     * Returns true if match, false otherwise
     * ```
     *
     * ## Security Best Practices:
     *
     * ### 1. Generic Error Messages
     * Both "user not found" and "wrong password" throw the same exception
     * - Prevents user enumeration attacks
     * - Attacker can't determine if email exists in database
     * - Both scenarios return: "Invalid Credentials"
     *
     * ### 2. Timing Attack Prevention
     * BCrypt's matches() method takes consistent time regardless of result
     * - Prevents attackers from inferring password correctness by timing
     * - PasswordEncoder handles this automatically
     *
     * ### 3. Account State Validation
     * Check if account is enabled before allowing login
     * - Supports account suspension/moderation
     * - Different exception (DisabledException) allows different handling
     * - Could be used for email verification flow
     *
     * ## Exception Handling Strategy:
     * ```kotlin
     * try {
     *     val user = userAuthService.authenticate(email, password)
     *     // Success: Generate JWT
     * } catch (e: BadCredentialsException) {
     *     // Spring Security returns 401 Unauthorized
     * } catch (e: DisabledException) {
     *     // Spring Security returns 403 Forbidden
     * }
     * ```
     *
     * ## Why Use Spring Security Exceptions?
     * - Standard exceptions recognized by Spring Security
     * - Automatic HTTP status code mapping (401, 403)
     * - Consistent error handling across the application
     * - Compatible with Spring Security's exception translation
     *
     * @see PasswordEncoder.matches Securely compares password with hash
     * @see BadCredentialsException Standard Spring Security exception for invalid credentials
     * @see DisabledException Standard Spring Security exception for disabled accounts
     */
    suspend fun authenticate(email: String, rawPassword: String): UserEntity {
        /*
         * Step 1: Find User by Email
         *
         * Reactive database query using R2DBC (non-blocking)
         * - suspend function allows coroutine to pause during database I/O
         * - Returns null if email not found
         */
        val user = userRepository.findByEmail(email)
            ?: throw BadCredentialsException("Invalid Credentials")
        /*
         * Security Note: Generic error message
         * Don't say "email not found" - reveals that email doesn't exist in system
         * Always use same message for "user not found" and "wrong password"
         */

        /*
         * Step 2: Verify Password Hash
         *
         * PasswordEncoder.matches() performs secure password comparison:
         * - Extracts salt from stored hash
         * - Hashes the raw password with that salt
         * - Compares hashed result with stored hash
         * - Returns true if they match, false otherwise
         *
         */
        if (!passwordEncoder.matches(rawPassword, user.passwordHash)) {
            throw BadCredentialsException("Invalid Credentials")
        }

        /*
         * Step 3: Check Account Status
         *
         * Verify the account is enabled before allowing authentication
         * - enabled=false could mean: email not verified, account suspended, etc.
         * - DisabledException is a Spring Security exception
         * - Results in 403 Forbidden HTTP status (vs 401 Unauthorized)
         */
        if (!user.enabled) {
            throw DisabledException("User Disabled")
        }

        /*
         * Step 4: Return Authenticated User
         *
         * If we reach this point:
         * - User exists ✓
         * - Password is correct ✓
         * - Account is enabled ✓
         *
         * Return the user entity to AuthController
         * - AuthController will use this to generate JWT token
         * - User's ID will be stored in JWT subject claim
         */
        return user
    }

    /**
     * # Register New User - Create Account
     *
     * Creates a new user account with securely hashed password.
     * This is called by AuthController during registration.
     *
     * ## Registration Flow:
     * ```
     * 1. User submits email + password to /auth/register
     * 2. AuthController validates input (@Validated annotation)
     * 3. AuthController calls this method
     * 4. This method hashes password and saves user
     * 5. Return created user entity
     * 6. (Future) Generate JWT and log user in immediately
     * ```
     *
     * ## Password Hashing Process:
     * ```
     * Input: "SecurePassword123!"
     *    ↓
     * passwordEncoder.encode()
     *    ↓
     * BCrypt generates random salt
     *    ↓
     * Combines password + salt
     *    ↓
     * Hashes with BCrypt (2^10 iterations)
     *    ↓
     * Output: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
     *          ^^^^  ^  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
     *          │     │  └─ Salt + Hash (Base64 encoded)
     *          │     └──── Work factor (2^10 = 1024 iterations)
     *          └────────── BCrypt version
     * ```
     *
     * @param userData Registration data from request (email, password)
     * @return UserEntity The newly created user (password hash NOT included in response)
     *
     * ## Spring Security Components Used:
     *
     * ### 1. PasswordEncoder.encode()
     * - Takes plaintext password → Returns BCrypt hash
     * - Automatically generates random salt
     * - Uses work factor configured in BCryptPasswordEncoder (default: 10)
     * - Result is safe to store in database
     *
     * ### 2. Spring Security User (Builder Pattern)
     * - Convenience class from Spring Security
     * - Not the same as our UserEntity!
     * - Used here to validate email/password format
     * - In this code, could be removed - not strictly necessary
     *
     * ## Security Considerations:
     *
     * ### 1. Never Store Plaintext Passwords
     * ```kotlin
     * ❌ WRONG: UserEntity(password = userData.password)
     * ✓ CORRECT: UserEntity(passwordHash = passwordEncoder.encode(userData.password))
     * ```
     *
     * ### 2. Hash Before Saving
     * - Hash password BEFORE database insert
     * - If insert fails, no plaintext password touches database
     * - No plaintext password in database logs or backups
     *
     * ### 3. Each Hash is Unique
     * Even the same password generates different hashes due to random salt:
     * ```
     * passwordEncoder.encode("test123") → "$2a$10$abc...xyz"
     * passwordEncoder.encode("test123") → "$2a$10$def...uvw"  (different!)
     * ```
     *
     * ## Future Enhancements:
     *
     * ### 1. Email Verification
     * ```kotlin
     * enabled = false  // Start disabled
     * // Send verification email
     * // User clicks link → Set enabled = true
     * ```
     *
     * ### 2. Password Strength Validation
     * ```kotlin
     * // Add to UserRegistrationDto:
     * @field:Pattern(regexp = "^(?=.*[A-Z])(?=.*[0-9])(?=.*[@#$%]).{8,}$")
     * val password: String
     * ```
     *
     * ### 3. Duplicate Email Check
     * ```kotlin
     * if (userRepository.existsByEmail(userData.email)) {
     *     throw EmailAlreadyExistsException()
     * }
     * ```
     *
     * ### 4. Return JWT on Registration
     * ```kotlin
     * val token = jwtService.generate(entity)
     * return RegistrationResponse(user = entity, token = token)
     * // User is logged in immediately after registration
     * ```
     *
     * @see PasswordEncoder.encode Hashes the password using BCrypt
     * @see BCryptPasswordEncoder Specific implementation configured in SecurityConfig
     * @see UserRegistrationDto Contains validation rules for registration input
     */
    suspend fun registerUser(userData: UserRegistrationDto): UserEntity {
        /*
         * Step 1: Extract Password from DTO
         *
         * UserRegistrationDto contains the plaintext password from HTTP request
         * We extract it to hash it (NEVER store plaintext!)
         */
        val rawPassword = userData.password

        /*
         * Step 2: Hash the Password
         *
         * PasswordEncoder.encode() performs BCrypt hashing:
         * - Generates random salt (different every time)
         * - Combines password + salt
         * - Hashes with configurable work factor (default: 2^10 iterations)
         * - Returns base64-encoded string safe for database storage
         *
         * Example transformation:
         * Input:  "SecurePassword123!"
         * Output: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
         *
         * The output contains:
         * - Algorithm version ($2a)
         * - Work factor ($10 = 2^10 iterations)
         * - Salt (22 characters)
         * - Hash (31 characters)
         */
        val encodedPassword = passwordEncoder.encode(rawPassword)

        /*
         * Validation: Ensure encoding succeeded
         * BCrypt should never return null, but this is defensive programming
         */
        require(encodedPassword != null)

        /*
         * Step 3: Create Spring Security User Object
         *
         * This uses Spring Security's User builder for convenience
         * Note: This is NOT the entity we save to database!
         * - Spring Security User is an in-memory representation
         * - We extract validated fields to create our UserEntity
         *
         * LEARNING NOTE: This step is actually redundant in this code
         * We could skip it and directly create UserEntity
         * Kept here for demonstration of Spring Security User class
         */
        val user = User
            .withUsername(userData.email)  // Spring Security calls it "username"
            .password(encodedPassword)      // Already hashed
            .build()

        /*
         * Step 4: Create Our Custom UserEntity
         *
         * Map the validated data to our domain entity
         * This is what gets saved to the database
         */
        val now = Instant.now()
        val entity = UserEntity(
            // Generate unique ID (UUID v4)
            id = UUID.randomUUID(),

            // Email serves as username in this application
            email = user.username,  // Or directly: userData.email

            // Store the BCrypt hash (NEVER the plaintext password!)
            passwordHash = encodedPassword,

            // Audit timestamps
            createdAt = now,
            updatedAt = now,
            deletedAt = null,  // Soft delete support (not yet implemented)

            // Account is immediately active
            // TODO: Set to false and implement email verification
            enabled = true
        )

        /*
         * Step 5: Persist to Database
         *
         * R2DBC repository save operation (non-blocking)
         * - suspend function: coroutine pauses during database I/O
         * - Returns the saved entity (with any database-generated fields)
         */
        userRepository.save(entity)

        /*
         * Step 6: Return Created User
         *
         * Controller will serialize this to JSON response
         * Note: UserEntity should NOT include passwordHash in JSON
         * Use @JsonIgnore on passwordHash field in UserEntity
         */
        return entity
    }

    /*
     * ## Complete Spring Security Integration Overview:
     *
     * This service sits at the heart of the authentication system:
     *
     * 1. **Password Hashing** (PasswordEncoder):
     *    - registerUser() uses encode() to hash new passwords
     *    - authenticate() uses matches() to verify passwords
     *    - BCrypt handles salt generation and verification automatically
     *
     * 2. **Standard Exceptions** (Spring Security):
     *    - BadCredentialsException → 401 Unauthorized
     *    - DisabledException → 403 Forbidden
     *    - Automatically handled by Spring Security's exception translation
     *
     * 3. **Authentication Flow**:
     *    AuthController → UserAuthService → PasswordEncoder
     *                  ↓
     *    If valid → JwtService → Generate token → Return to client
     *                  ↓
     *    If invalid → Exception → Spring Security → 401/403 response
     *
     * 4. **Dependency Injection**:
     *    - PasswordEncoder injected from SecurityConfig
     *    - UserRepository injected by Spring Data R2DBC
     *    - This service injected into AuthController
     *
     * ## Testing This Service:
     * ```kotlin
     * // Unit test example
     * @Test
     * fun `authenticate should return user when credentials are valid`() = runBlocking {
     *     val user = UserEntity(...)
     *     whenever(userRepository.findByEmail("test@example.com")).thenReturn(user)
     *     whenever(passwordEncoder.matches("password", user.passwordHash)).thenReturn(true)
     *
     *     val result = userAuthService.authenticate("test@example.com", "password")
     *
     *     assertEquals(user, result)
     * }
     * ```
     *
     * ## Key Learning Points:
     * 1. Never store plaintext passwords - always hash with PasswordEncoder
     * 2. Never compare passwords manually - use PasswordEncoder.matches()
     * 3. Use Spring Security exceptions for consistent error handling
     * 4. Validate account state (enabled) before authentication
     * 5. Generic error messages prevent user enumeration
     * 6. Separate business logic (service) from HTTP handling (controller)
     */
}
