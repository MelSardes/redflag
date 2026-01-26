package com.sardes.redflagapi

import com.sardes.redflagapi.security.JwtAuthenticationFilter
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity
import org.springframework.security.config.web.server.SecurityWebFiltersOrder
import org.springframework.security.config.web.server.ServerHttpSecurity
import org.springframework.security.config.web.server.invoke
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.web.server.SecurityWebFilterChain

/**
 * # Spring Security Configuration - Complete Learning Guide
 *
 * This is the **central configuration class** for Spring Security in a reactive (WebFlux) application.
 * Understanding this file is crucial for learning how Spring Security protects your REST API.
 *
 * ## What is Spring Security?
 * Spring Security is a powerful framework that provides:
 * - **Authentication**: Verifying user identity ("who are you?")
 * - **Authorization**: Controlling access to resources ("what can you do?")
 * - **Protection**: Against common attacks (CSRF, session fixation, etc.)
 *
 * ## Two Key Annotations:
 *
 * ### @Configuration
 * - Tells Spring this class contains bean definitions (methods annotated with @Bean)
 * - Spring will process this class at startup and register the beans in the application context
 * - Beans are singleton objects managed by Spring's dependency injection container
 *
 * ### @EnableWebFluxSecurity
 * - Activates Spring Security for reactive web applications (WebFlux)
 * - Imports default security configurations tailored for reactive programming
 * - WebFlux alternative to @EnableWebSecurity (which is for traditional servlet-based apps)
 *
 * ## Spring Security Architecture Overview:
 * ```
 * HTTP Request
 *    ↓
 * [Security Filter Chain] ← Multiple filters process the request
 *    ↓
 * [JwtAuthenticationFilter] ← Our custom filter extracts JWT and creates Authentication
 *    ↓
 * [Authorization Check] ← Spring Security checks if user can access the endpoint
 *    ↓
 * [Controller] ← If authorized, request reaches your business logic
 * ```
 *
 * ## Key Concepts in This Config:
 * 1. **PasswordEncoder**: Securely hashes passwords (never store plaintext!)
 * 2. **SecurityWebFilterChain**: Defines which endpoints require authentication
 * 3. **Filter Registration**: Plugs our JWT filter into the security pipeline
 *
 * ## Authentication vs Authorization (Critical Difference):
 * - **Authentication** (JwtAuthenticationFilter): Identifies the user from JWT token
 * - **Authorization** (SecurityWebFilterChain): Decides if that user can access a specific endpoint
 *
 * @see JwtAuthenticationFilter Custom filter that extracts and validates JWT tokens
 * @see PasswordEncoder Spring Security's abstraction for password hashing
 * @see SecurityWebFilterChain Reactive equivalent of Spring MVC's HttpSecurity
 */
@Configuration
@EnableWebFluxSecurity
class SecurityConfig {

    /**
     * # Password Encoder Bean - Secure Password Storage
     *
     * ## What is a PasswordEncoder?
     * - Spring Security's interface for hashing and verifying passwords
     * - **Never store passwords in plaintext** - always hash them!
     * - Hashing is one-way: you can't reverse a hash to get the original password
     *
     * ## Why BCrypt?
     * BCryptPasswordEncoder is the industry-standard choice because:
     * 1. **Adaptive**: Uses a "work factor" - can be made slower as computers get faster
     * 2. **Salted**: Automatically adds random data to each password before hashing
     *    - Same password → Different hash each time (prevents rainbow table attacks)
     * 3. **Secure**: Resistant to brute-force attacks due to computational cost
     *
     * ## How it Works:
     * ```kotlin
     * // During registration:
     * val hash = passwordEncoder.encode("myPassword123")
     * // Returns: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
     * //          ^    ^  ^-- Random salt (29 chars)
     * //          |    |
     * //          |    +--- Work factor (2^10 iterations)
     * //          +-------- BCrypt algorithm version
     *
     * // During login:
     * val isValid = passwordEncoder.matches("myPassword123", storedHash)  // true
     * val isValid = passwordEncoder.matches("wrongPassword", storedHash)   // false
     * ```
     *
     * ## Spring Bean Lifecycle:
     * - @Bean tells Spring to call this method once at startup
     * - The returned BCryptPasswordEncoder is stored in the application context
     * - Spring will inject this encoder wherever PasswordEncoder is needed (UserAuthService, etc.)
     *
     * @return PasswordEncoder implementation using BCrypt hashing algorithm
     * @see BCryptPasswordEncoder Spring Security's BCrypt implementation
     * @see UserAuthService Uses this encoder to hash passwords during registration
     */
    @Bean
    fun passwordEncoder(): PasswordEncoder = BCryptPasswordEncoder()

    /**
     * # Security Filter Chain - The Core Authorization Configuration
     *
     * This method defines the **authorization rules** for your entire application.
     * It's called once at startup to build the security filter chain.
     *
     * ## What is SecurityWebFilterChain?
     * - Reactive (WebFlux) equivalent of traditional Spring Security's HttpSecurity
     * - A chain of filters that process each HTTP request
     * - Each filter can authenticate, authorize, or modify the request
     *
     * ## Method Parameters (Dependency Injection):
     * @param http ServerHttpSecurity - DSL builder for configuring security
     *             Spring automatically provides this parameter
     * @param jwtAuthenticationFilter Our custom JWT filter (Spring finds it via @Component)
     *
     * @return SecurityWebFilterChain The configured filter chain ready to process requests
     *
     * ## Configuration Breakdown:
     * This method uses Kotlin DSL (Domain Specific Language) syntax: `http { ... }`
     * Each block configures a different aspect of security
     */
    @Bean
    fun springSecurityFilterChain(
        http: ServerHttpSecurity,
        jwtAuthenticationFilter: JwtAuthenticationFilter
    ): SecurityWebFilterChain {
        return http {
            /*
             * SECTION 1: Disable Session-Based Security Features
             *
             * Traditional web apps use sessions (stored on server) to track logged-in users.
             * REST APIs use tokens (stateless) - the server doesn't store any session data.
             */

            // CSRF (Cross-Site Request Forgery) Protection
            csrf { disable() }
            /*
             * Why disable CSRF?
             * - CSRF protection requires session cookies
             * - JWT-based APIs are stateless (no cookies, no sessions)
             * - CSRF attacks exploit browser's automatic cookie sending
             * - Since we use Authorization header (not cookies), CSRF isn't a threat
             *
             * When to keep CSRF enabled:
             * - If your API uses session-based authentication
             * - If you're building a traditional web app with forms
             */

            // HTTP Basic Authentication
            httpBasic { disable() }
            /*
             * HTTP Basic sends username:password encoded in Base64 with every request
             * Example: "Authorization: Basic dXNlcm5hbWU6cGFzc3dvcmQ="
             *
             * Why disable it?
             * - We're using JWT tokens instead (more secure, stateless)
             * - Basic auth credentials are sent with every request (higher exposure risk)
             * - No expiration mechanism (JWT tokens expire)
             */

            // Form-Based Login
            formLogin { disable() }
            /*
             * Form login is for browser-based apps with HTML login pages
             * Spring Security can auto-generate a login form (/login)
             *
             * Why disable it?
             * - We're building a REST API (JSON in/out, not HTML forms)
             * - Our frontend (React/Angular/etc.) will send login credentials to /auth/login
             * - We return JWT tokens, not redirect to a success page
             */

            /*
             * SECTION 2: Authorization Rules - Who Can Access What?
             *
             * This is where you define your **access control policy**.
             * Rules are evaluated in order from top to bottom - first match wins!
             */
            authorizeExchange {
                /*
                 * permitAll: Accessible to everyone (authenticated or not)
                 *
                 * Public endpoints that should never require authentication:
                 */

                // Login endpoint - users must be able to login without already being logged in!
                authorize("/auth/login", permitAll)

                // Registration endpoint - new users need to create accounts
                authorize("/auth/register", permitAll)

                // Health check - infrastructure/monitoring tools need unrestricted access
                authorize("/health", permitAll)
                /*
                 * Health checks are typically used by:
                 * - Load balancers (AWS ELB, Nginx)
                 * - Container orchestration (Kubernetes liveness probes)
                 * - Monitoring systems (Prometheus, DataDog)
                 */

                /*
                 * authenticated: Requires a valid Authentication object in SecurityContext
                 *
                 * How does Spring Security know if a user is authenticated?
                 * 1. JwtAuthenticationFilter runs first
                 * 2. If JWT is valid, it creates UsernamePasswordAuthenticationToken
                 * 3. Spring Security checks: "Does SecurityContext have an Authentication?"
                 * 4. If yes → Allow access
                 * 5. If no → Return 401 Unauthorized
                 */

                // Example of a protected endpoint
                authorize("/secure/ping", authenticated)

                // Default rule: all other endpoints require authentication
                authorize(anyExchange, authenticated)
                /*
                 * anyExchange: Catches all requests not matched by previous rules
                 *
                 * Common authorization options:
                 * - permitAll: Public access
                 * - authenticated: Any logged-in user
                 * - hasRole("ADMIN"): User must have ADMIN role
                 * - hasAuthority("WRITE"): User must have specific permission
                 * - denyAll: Always reject (useful for admin endpoints during development)
                 */
            }

            /*
             * SECTION 3: Register Custom Authentication Filter
             *
             * Spring Security processes requests through a chain of filters.
             * Each filter has a specific position/order in the chain.
             */
            addFilterAt(jwtAuthenticationFilter, SecurityWebFiltersOrder.AUTHENTICATION)
            /*
             * addFilterAt: Registers our custom filter at a specific position
             *
             * Parameters:
             * 1. jwtAuthenticationFilter: Our custom filter instance
             * 2. SecurityWebFiltersOrder.AUTHENTICATION: The position in the filter chain
             *
             * Filter Chain Order (simplified):
             * 1. FIRST (security headers, CORS)
             * 2. AUTHENTICATION ← Our JwtAuthenticationFilter goes here
             * 3. AUTHORIZATION (check if user can access endpoint)
             * 4. LAST (exception handling)
             *
             * Why AUTHENTICATION position?
             * - Runs before authorization checks
             * - Allows our filter to set up Authentication object
             * - Authorization filters can then use that Authentication to make decisions
             *
             * Alternative methods:
             * - addFilterBefore(filter, order): Insert before a specific filter
             * - addFilterAfter(filter, order): Insert after a specific filter
             */
        }
    }
    /*
     * ## How This All Works Together:
     *
     * Example Request Flow:
     * ```
     * 1. Client sends: POST /secure/ping
     *    Headers: Authorization: Bearer eyJhbGc...
     *
     * 2. JwtAuthenticationFilter (AUTHENTICATION position):
     *    - Extracts JWT from header
     *    - Validates signature and expiration
     *    - Creates Authentication object with user ID
     *    - Stores in ReactiveSecurityContextHolder
     *
     * 3. Authorization Check:
     *    - Spring Security sees request to "/secure/ping"
     *    - Rule says: authorize("/secure/ping", authenticated)
     *    - Checks: "Is there an Authentication in SecurityContext?"
     *    - If yes → Continue to controller
     *    - If no → Return 401 Unauthorized
     *
     * 4. Controller receives request and processes business logic
     * ```
     *
     * ## Common Pitfalls for Learners:
     * 1. **Order matters**: authorize() rules are evaluated top-to-bottom
     *    - Put specific rules before general ones
     *    - anyExchange should always be last
     *
     * 2. **Authentication ≠ Authorization**:
     *    - Authentication identifies the user (JwtAuthenticationFilter)
     *    - Authorization controls access (SecurityWebFilterChain rules)
     *
     * 3. **Stateless design**:
     *    - No sessions means every request must include the JWT
     *    - Server doesn't remember previous requests
     *    - Scales better (no session storage needed)
     *
     * 4. **Security context lifetime**:
     *    - Created per-request
     *    - Destroyed after response is sent
     *    - Not shared between requests (unlike servlet ThreadLocal)
     */
}
