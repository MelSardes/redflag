package com.sardes.redflagapi.user

/**
 * Incoming login payload. Credentials are sent over HTTPS.
 */
data class LoginRequest(
    val email: String,
    val password: String
)

/**
 * Response payload containing a signed JWT.
 */
data class LoginResponse(
    val token: String
)
