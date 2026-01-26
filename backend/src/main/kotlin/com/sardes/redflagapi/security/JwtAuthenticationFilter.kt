package com.sardes.redflagapi.security

import com.sardes.redflagapi.user.JwtService
import kotlinx.coroutines.reactor.awaitSingleOrNull
import kotlinx.coroutines.reactor.mono
import org.slf4j.LoggerFactory
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.context.ReactiveSecurityContextHolder
import org.springframework.stereotype.Component
import org.springframework.web.server.ServerWebExchange
import org.springframework.web.server.WebFilter
import org.springframework.web.server.WebFilterChain
import reactor.core.publisher.Mono

/**
 * # JWT Authentication Filter - Learning Guide
 *
 * This filter is a crucial component in securing a reactive Spring Boot application using JWT tokens.
 * It runs on **every incoming HTTP request** before it reaches your controllers.
 *
 * ## What is a WebFilter?
 * - In Spring WebFlux (reactive web framework), a `WebFilter` intercepts requests and responses
 * - Similar to servlet filters in Spring MVC, but designed for non-blocking, reactive streams
 * - Think of it as middleware that can inspect and modify requests as they flow through your application
 *
 * ## Why do we need this filter?
 * 1. **Stateless Authentication**: JWT tokens allow us to authenticate users without server-side sessions
 * 2. **Security Context**: Spring Security needs to know "who is the current user?" for each request
 * 3. **Authorization**: Once authenticated, Spring Security can enforce access rules (e.g., @PreAuthorize)
 *
 * ## How JWT Authentication Works (High-Level Flow):
 * ```
 * Client Request → JwtAuthenticationFilter → Parse Token → Set Security Context → Continue to Controller
 * ```
 *
 * ## What happens in this filter:
 * 1. Extract the "Authorization" header from the request
 * 2. Validate the JWT token
 * 3. If valid: Store user information in Spring Security's context
 * 4. If invalid or missing: Allow request to continue as "anonymous" (authorization rules will handle rejection)
 *
 * @property jwtService Service that handles JWT parsing and validation logic
 *
 * @see WebFilter Spring WebFlux interface for request/response filtering
 * @see JwtService Custom service that parses and validates JWT tokens
 */
@Component // Spring annotation: registers this class as a bean in the application context
class JwtAuthenticationFilter(
    // Constructor injection: Spring automatically provides the JwtService instance
    private val jwtService: JwtService,
) : WebFilter {

    // Logger for debugging and monitoring authentication attempts
    // Using SLF4J (Simple Logging Facade for Java) - industry standard logging abstraction
    private val logger = LoggerFactory.getLogger(this::class.java)

    /**
     * # Core Filter Method - Processes Every HTTP Request
     *
     * This method is called automatically by Spring WebFlux for each incoming request.
     * It follows a non-blocking, reactive programming model using Project Reactor.
     *
     * ## Method Parameters:
     * @param exchange Contains the HTTP request and response objects (reactive version of HttpServletRequest/Response)
     * @param chain Represents the next filter/handler in the processing chain
     *
     * @return Mono<Void> A reactive type representing asynchronous completion with no value
     *         - Think of Mono as a "promise" or "future" that completes later
     *         - Mono<Void> means "this will complete, but won't return a value"
     *
     * ## Authentication Strategy:
     * This filter implements a **permissive** approach:
     * - Valid token → User is authenticated
     * - Invalid/missing token → Request continues as anonymous
     * - Authorization rules (in SecurityConfig) decide if anonymous users can access specific endpoints
     *
     * ## Why not reject invalid tokens immediately?
     * - Some endpoints (like /api/auth/register, /api/auth/login) should be accessible without authentication
     * - Separation of concerns: this filter only handles authentication (who are you?)
     * - SecurityConfig handles authorization (what are you allowed to do?)
     */
    override fun filter(
        exchange: ServerWebExchange,
        chain: WebFilterChain,
    ): Mono<Void> {
        /*
         * STEP 1: Extract the Authorization Header
         *
         * HTTP Authorization header format: "Authorization: Bearer <token>"
         * - "Bearer" is the authentication scheme (commonly used for JWT)
         * - The token is a base64-encoded string with three parts: header.payload.signature
         */
        val authHeader = exchange.request.headers.getFirst("Authorization")

        // Early return: if no token is provided, continue as anonymous user
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            // chain.filter() passes the request to the next filter or controller
            return chain.filter(exchange)
        }

        /*
         * STEP 2: Extract the Raw JWT Token
         *
         * Example transformation:
         * Input:  "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
         * Output: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
         */
        val token = authHeader.removePrefix("Bearer ").trim()

        /*
         * STEP 3: Process Token in Reactive Context
         *
         * mono { } builder: Converts suspending coroutine code into a reactive Mono
         * - Allows us to use Kotlin coroutines (suspend functions) within reactive streams
         * - Bridges the gap between Kotlin coroutines and Project Reactor
         */
        return mono {
            try {
                /*
                 * STEP 4: Parse and Validate JWT Token
                 *
                 * JwtService.parse() will:
                 * - Verify the token signature (ensures it wasn't tampered with)
                 * - Check expiration date (rejects expired tokens)
                 * - Extract claims (user data stored in the token)
                 *
                 * If any check fails, it throws JwtException
                 */
                val claims = jwtService.parse(token)

                /*
                 * STEP 5: Extract User Identifier
                 *
                 * JWT "subject" claim (sub): Standard place to store the user identifier
                 * - In this app, we store the user's database ID
                 * - Could also be username, email, or any unique identifier
                 */
                val userId = claims.subject

                /*
                 * STEP 6: Create Spring Security Authentication Object
                 *
                 * UsernamePasswordAuthenticationToken is Spring Security's standard authentication object
                 * Despite the name, it works for any authentication mechanism (including JWT)
                 *
                 * Constructor parameters:
                 * 1. principal: The authenticated user's identity (userId in our case)
                 * 2. credentials: Usually the password, but we use null because JWT doesn't need it
                 * 3. authorities: List of roles/permissions (e.g., ROLE_USER, ROLE_ADMIN)
                 *    - Currently empty, but you could extract roles from JWT claims
                 */
                val auth = UsernamePasswordAuthenticationToken(
                    userId,      // This becomes SecurityContext.authentication.principal
                    null,        // No credentials needed after JWT validation
                    emptyList()  // Add roles here if you implement role-based access control (RBAC)
                )

                /*
                 * STEP 7: Store Authentication in Reactive Security Context
                 *
                 * Key Concept: Reactive Context vs ThreadLocal
                 * - Traditional Spring MVC: Uses ThreadLocal to store security context (one thread per request)
                 * - Spring WebFlux: Request handling spans multiple threads, so ThreadLocal won't work
                 * - Solution: Store context in Reactor's Context (flows with the reactive stream)
                 *
                 * What's happening here:
                 * 1. ReactiveSecurityContextHolder.withAuthentication(auth) creates a context updater
                 * 2. chain.filter(exchange) continues processing the request
                 * 3. .contextWrite(ctx) adds authentication to the reactive context
                 * 4. .awaitSingleOrNull() suspends until the request completes (converts Mono to coroutine)
                 *
                 * Now, any downstream code can access the authenticated user via:
                 * ReactiveSecurityContextHolder.getContext() or @AuthenticationPrincipal
                 */
                ReactiveSecurityContextHolder.withAuthentication(auth).let { ctx ->
                    chain.filter(exchange).contextWrite(ctx)
                }.awaitSingleOrNull()

            } catch (ex: io.jsonwebtoken.JwtException) {
                /*
                 * STEP 8: Handle Invalid Tokens Gracefully
                 *
                 * Common JWT exceptions:
                 * - ExpiredJwtException: Token has expired (user needs to login again)
                 * - SignatureException: Token signature is invalid (possible tampering)
                 * - MalformedJwtException: Token format is incorrect
                 *
                 * Strategy: Log the error but don't fail the request
                 * - Request continues as anonymous (no authentication set)
                 * - If the endpoint requires authentication, SecurityConfig will reject it with 401
                 * - This prevents information leakage about why authentication failed
                 */
                logger.debug("Invalid JWT token: ${ex.message}")

                // Continue request processing without authentication
                // The user will be treated as anonymous (not authenticated)
                chain.filter(exchange).awaitSingleOrNull()
            }
        }
    }
}
