package com.sardes.redflagapi

import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.runApplication
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController

/**
 * # Backend Application - Spring Boot Entry Point
 *
 * This is the **main entry point** for the entire Spring Boot application.
 * When you run this file, it bootstraps the entire backend server.
 *
 * ## What is @SpringBootApplication?
 * This single annotation is actually a combination of three powerful annotations:
 *
 * ### 1. @Configuration
 * - Marks this class as a source of bean definitions
 * - Allows defining @Bean methods (though we don't have any here)
 * - Processed during application startup
 *
 * ### 2. @EnableAutoConfiguration
 * - **Magic of Spring Boot**: Automatically configures beans based on classpath
 * - Sees spring-security-webflux on classpath → Configures Spring Security
 * - Sees spring-data-r2dbc on classpath → Configures reactive database access
 * - Sees spring-boot-starter-webflux → Configures reactive web server (Netty)
 * - Reads application.yml and auto-configures accordingly
 *
 * ### 3. @ComponentScan
 * - Scans package `com.sardes.redflagapi` and sub-packages
 * - Finds all classes annotated with: @Component, @Service, @Repository, @Controller
 * - Registers them as beans in the application context
 *
 * ## Spring Security Components Found by Component Scan:
 * - **SecurityConfig** (@Configuration, @EnableWebFluxSecurity)
 * - **JwtAuthenticationFilter** (@Component, WebFilter)
 * - **AuthController** (@RestController)
 * - **UserAuthService** (@Service)
 * - **JwtService** (@Service)
 * - **UserRepository** (Spring Data interface)
 *
 * ## Application Startup Sequence:
 * ```
 * 1. JVM calls main() function
 *    ↓
 * 2. runApplication<BackendApplication>() starts Spring Boot
 *    ↓
 * 3. Component scanning finds all @Component, @Service, @Controller classes
 *    ↓
 * 4. Auto-configuration detects libraries and configures them
 *    ↓
 * 5. SecurityConfig creates PasswordEncoder and SecurityWebFilterChain beans
 *    ↓
 * 6. JwtAuthenticationFilter registered in filter chain
 *    ↓
 * 7. Database connection pool initialized (R2DBC)
 *    ↓
 * 8. Netty web server starts on port 8080 (or configured port)
 *    ↓
 * 9. Application is ready to accept HTTP requests
 * ```
 *
 * ## Spring Security Integration:
 * - SecurityConfig is automatically loaded and applied
 * - PasswordEncoder bean becomes available for dependency injection
 * - SecurityWebFilterChain bean configures authorization rules
 * - JwtAuthenticationFilter is registered in the filter chain
 *
 * ## Configuration Files Loaded:
 * - application.yml (or application.properties)
 * - application-{profile}.yml (e.g., application-dev.yml, application-prod.yml)
 * - Environment variables
 * - Command-line arguments
 *
 * ## Running the Application:
 * ```bash
 * # Using Gradle
 * ./gradlew bootRun
 *
 * # Using Java directly
 * java -jar backend.jar
 *
 * # With specific profile
 * ./gradlew bootRun --args='--spring.profiles.active=dev'
 * ```
 *
 * @see SecurityConfig Spring Security configuration loaded at startup
 * @see JwtAuthenticationFilter Custom authentication filter registered automatically
 */
@SpringBootApplication
class BackendApplication

/**
 * # Main Function - JVM Entry Point
 *
 * This is where the JVM starts execution when you run the application.
 * It delegates to Spring Boot's runApplication() function to bootstrap everything.
 *
 * ## What runApplication<T>() Does:
 * 1. Creates a SpringApplication instance with BackendApplication as the primary source
 * 2. Processes command-line arguments (--spring.profiles.active=dev, --server.port=9090, etc.)
 * 3. Sets up the application context (dependency injection container)
 * 4. Runs component scanning to find all Spring beans
 * 5. Executes auto-configuration based on classpath and properties
 * 6. Starts embedded web server (Netty for WebFlux)
 * 7. Publishes application events (ApplicationStartedEvent, etc.)
 * 8. Keeps the application running until explicitly stopped
 *
 * ## Command-Line Arguments:
 * ```bash
 * # Change server port
 * java -jar app.jar --server.port=9090
 *
 * # Activate dev profile (loads application-dev.yml)
 * java -jar app.jar --spring.profiles.active=dev
 *
 * # Override JWT secret
 * java -jar app.jar --jwt.secret=my-secret-key
 * ```
 *
 * ## Spring Security Initialization During Startup:
 * ```
 * runApplication() starts
 *    ↓
 * Component scan finds SecurityConfig
 *    ↓
 * @EnableWebFluxSecurity imports Spring Security auto-config
 *    ↓
 * SecurityConfig.passwordEncoder() bean created
 *    ↓
 * SecurityConfig.springSecurityFilterChain() bean created
 *    ↓
 * JwtAuthenticationFilter registered in filter chain at AUTHENTICATION position
 *    ↓
 * Spring Security is ready to protect endpoints
 * ```
 *
 * @param args Command-line arguments passed to the application
 */
fun main(args: Array<String>) {
    /*
     * Start the Spring Boot application
     *
     * Generic type <BackendApplication> tells Spring which class is the primary configuration
     * *args spreads the array into vararg parameter (Kotlin syntax)
     *
     * This function blocks until the application is shut down
     */
    runApplication<BackendApplication>(*args)
}

/**
 * # Test Controller - Example Endpoints for Learning
 *
 * This controller demonstrates the difference between **public** and **protected** endpoints.
 * Use these endpoints to test your Spring Security configuration.
 *
 * ## Why @RestController?
 * - Combines @Controller and @ResponseBody
 * - All methods automatically return JSON/text responses
 * - No need for manual serialization
 *
 * ## Spring Security Configuration for These Endpoints:
 * In SecurityConfig:
 * ```kotlin
 * authorize("/health", permitAll)         // Public - anyone can access
 * authorize("/secure/ping", authenticated) // Protected - requires valid JWT
 * ```
 *
 * ## Testing Security:
 * ```bash
 * # 1. Public endpoint - works without authentication
 * curl http://localhost:8080/health
 * # Expected: "Hello RedFlag" (200 OK)
 *
 * # 2. Protected endpoint - fails without JWT
 * curl http://localhost:8080/secure/ping
 * # Expected: 401 Unauthorized
 *
 * # 3. Get a JWT token by logging in
 * TOKEN=$(curl -X POST http://localhost:8080/auth/login \
 *   -H "Content-Type: application/json" \
 *   -d '{"email":"user@example.com","password":"password"}' \
 *   | jq -r '.token')
 *
 * # 4. Protected endpoint - works with valid JWT
 * curl http://localhost:8080/secure/ping \
 *   -H "Authorization: Bearer $TOKEN"
 * # Expected: "RedFlag is Responding" (200 OK)
 *
 * # 5. Protected endpoint - fails with invalid JWT
 * curl http://localhost:8080/secure/ping \
 *   -H "Authorization: Bearer invalid.token.here"
 * # Expected: 401 Unauthorized
 * ```
 *
 * ## Request Flow for Protected Endpoint:
 * ```
 * GET /secure/ping
 * Authorization: Bearer eyJhbGc...
 *    ↓
 * [SecurityWebFilterChain] Multiple filters process request
 *    ↓
 * [JwtAuthenticationFilter] Extracts and validates JWT
 *    ↓ (if valid)
 * Creates UsernamePasswordAuthenticationToken with user ID
 *    ↓
 * Stores in ReactiveSecurityContextHolder
 *    ↓
 * [Authorization Check] SecurityConfig rules: authorize("/secure/ping", authenticated)
 *    ↓
 * Checks: Is there an Authentication in SecurityContext?
 *    ↓ (yes)
 * [TestController.ping()] Method executes
 *    ↓
 * Returns: "RedFlag is Responding"
 * ```
 *
 * @see SecurityConfig Defines which endpoints require authentication
 * @see JwtAuthenticationFilter Validates JWT tokens and creates Authentication
 */
@RestController
class TestController {

    /**
     * # Health Check Endpoint - Public Access
     *
     * This endpoint is used by infrastructure to verify the application is running.
     * It's configured as **permitAll** in SecurityConfig - no authentication required.
     *
     * ## Use Cases:
     * - Load balancer health checks (AWS ALB, Nginx)
     * - Kubernetes liveness/readiness probes
     * - Monitoring systems (Prometheus, DataDog)
     * - CI/CD pipeline smoke tests
     *
     * ## Spring Security Configuration:
     * In SecurityConfig.kt:
     * ```kotlin
     * authorize("/health", permitAll)
     * ```
     *
     * ## Why Public?
     * - Infrastructure tools can't authenticate (no user credentials)
     * - Health check should work even if auth system is broken
     * - Don't want to expose sensitive info (just simple "I'm alive" message)
     *
     * ## Example Request:
     * ```bash
     * curl http://localhost:8080/health
     * # Response: "Hello RedFlag"
     * # Status: 200 OK
     * # No Authorization header needed
     * ```
     *
     * ## What Happens Internally:
     * 1. Request arrives at Spring Security filter chain
     * 2. JwtAuthenticationFilter sees no JWT token (or ignores it for this endpoint)
     * 3. Authorization check: SecurityConfig says "/health" is permitAll
     * 4. Request reaches this method without authentication
     * 5. Returns simple text response
     *
     * @return String A simple message indicating the application is alive
     */
    @GetMapping("/health")
    fun health() = "Hello RedFlag"

    /**
     * # Secure Ping Endpoint - Protected Access
     *
     * This endpoint demonstrates **authenticated** access control.
     * It requires a valid JWT token in the Authorization header.
     *
     * ## Spring Security Configuration:
     * In SecurityConfig.kt:
     * ```kotlin
     * authorize("/secure/ping", authenticated)
     * ```
     *
     * ## What "authenticated" Means:
     * - Spring Security must find a valid Authentication object in SecurityContext
     * - JwtAuthenticationFilter creates this object from a valid JWT token
     * - If no Authentication exists → Spring Security returns 401 Unauthorized
     *
     * ## Example Request (Success):
     * ```bash
     * # First, login to get a token
     * TOKEN=$(curl -X POST http://localhost:8080/auth/login \
     *   -H "Content-Type: application/json" \
     *   -d '{"email":"user@example.com","password":"SecurePassword123!"}' \
     *   | jq -r '.token')
     *
     * # Then, use the token to access protected endpoint
     * curl http://localhost:8080/secure/ping \
     *   -H "Authorization: Bearer $TOKEN"
     *
     * # Response: "RedFlag is Responding"
     * # Status: 200 OK
     * ```
     *
     * ## Example Request (Failure - No Token):
     * ```bash
     * curl http://localhost:8080/secure/ping
     *
     * # Response: Unauthorized
     * # Status: 401 Unauthorized
     * ```
     *
     * ## Example Request (Failure - Invalid Token):
     * ```bash
     * curl http://localhost:8080/secure/ping \
     *   -H "Authorization: Bearer invalid.token.here"
     *
     * # Response: Unauthorized
     * # Status: 401 Unauthorized
     * ```
     *
     * ## What Happens Internally (Success Case):
     * ```
     * 1. Client sends request with "Authorization: Bearer eyJhbGc..."
     *    ↓
     * 2. JwtAuthenticationFilter intercepts request
     *    ↓
     * 3. Extracts token from Authorization header
     *    ↓
     * 4. JwtService.parse(token) validates signature and expiration
     *    ↓
     * 5. If valid: Creates UsernamePasswordAuthenticationToken
     *    ↓
     * 6. Stores Authentication in ReactiveSecurityContextHolder
     *    ↓
     * 7. Authorization check: "/secure/ping" requires authenticated
     *    ↓
     * 8. Spring Security checks: Is Authentication present in context?
     *    ↓
     * 9. Yes → Allow request to reach controller
     *    ↓
     * 10. This method executes and returns response
     * ```
     *
     * ## What Happens Internally (Failure Case):
     * ```
     * 1. Client sends request without token OR with invalid token
     *    ↓
     * 2. JwtAuthenticationFilter tries to validate token
     *    ↓
     * 3. Validation fails OR no token present
     *    ↓
     * 4. No Authentication object created (SecurityContext is empty)
     *    ↓
     * 5. Authorization check: "/secure/ping" requires authenticated
     *    ↓
     * 6. Spring Security checks: Is Authentication present?
     *    ↓
     * 7. No → Spring Security returns 401 Unauthorized
     *    ↓
     * 8. This method NEVER executes
     * ```
     *
     * ## Accessing Current User (Future Enhancement):
     * If you need to know which user is making the request:
     * ```kotlin
     * @GetMapping("/secure/ping")
     * suspend fun ping(@AuthenticationPrincipal userId: String): String {
     *     // userId contains the user ID from JWT subject claim
     *     return "RedFlag is Responding to user: $userId"
     * }
     * ```
     *
     * @return String A simple message indicating successful authentication
     *
     * @see SecurityConfig Authorization rule: authorize("/secure/ping", authenticated)
     * @see JwtAuthenticationFilter Creates Authentication from JWT token
     */
    @GetMapping("/secure/ping")
    fun ping() = "RedFlag is Responding"

    /*
     * ## Learning Exercise - Try These Variations:
     *
     * 1. **Role-Based Access Control** (not yet implemented):
     *    ```kotlin
     *    @GetMapping("/admin/users")
     *    fun listUsers() = "Admin only!"
     *
     *    // In SecurityConfig:
     *    authorize("/admin/**", hasRole("ADMIN"))
     *    ```
     *
     * 2. **Permission-Based Access**:
     *    ```kotlin
     *    @GetMapping("/posts/delete")
     *    fun deletePosts() = "Deleted!"
     *
     *    // In SecurityConfig:
     *    authorize("/posts/delete", hasAuthority("DELETE_POSTS"))
     *    ```
     *
     * 3. **Method-Level Security**:
     *    ```kotlin
     *    @PreAuthorize("hasRole('ADMIN')")
     *    @GetMapping("/sensitive")
     *    fun sensitiveData() = "Top secret!"
     *
     *    // Requires @EnableReactiveMethodSecurity in SecurityConfig
     *    ```
     *
     * ## Complete Authentication Journey:
     * 1. User registers → POST /auth/register → Password hashed and stored
     * 2. User logs in → POST /auth/login → JWT token generated and returned
     * 3. User stores token → Client-side storage (localStorage, memory, etc.)
     * 4. User accesses protected endpoint → GET /secure/ping with Authorization header
     * 5. JwtAuthenticationFilter validates token → Creates Authentication object
     * 6. Spring Security checks authorization rules → Grants access
     * 7. Controller method executes → Returns response
     *
     * ## Common Issues and Debugging:
     * - **401 Unauthorized**: Token missing, expired, or invalid signature
     * - **403 Forbidden**: Token valid but user lacks required role/permission
     * - **500 Internal Error**: Check JWT secret configuration, database connection
     *
     * ## Next Steps for Learning:
     * 1. Implement role-based access control (ROLE_USER, ROLE_ADMIN)
     * 2. Add refresh token endpoint for extending sessions
     * 3. Implement logout (token blacklist)
     * 4. Add password reset functionality
     * 5. Implement account email verification
     */
     */

}
