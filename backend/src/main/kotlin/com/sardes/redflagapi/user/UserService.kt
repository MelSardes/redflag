package com.sardes.redflagapi.user

import org.slf4j.Logger
import org.slf4j.LoggerFactory
import org.springframework.security.core.userdetails.User
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.stereotype.Service
import java.time.Instant
import java.util.UUID

@Service
class UserService(
    private val userRepository: UserRepository,
    private val passwordEncoder: PasswordEncoder
) {
    suspend fun registerUser(userData: UserRegistrationDto): UserEntity {

        val rawPassword = userData.password
        val encodedPassword = passwordEncoder.encode(rawPassword)

        require(encodedPassword != null)

        val user = User.withUsername(userData.email).password(encodedPassword).build()

        val now = Instant.now()
        val entity = UserEntity(
            id = UUID.randomUUID(),
            email = user.username,
            passwordHash = encodedPassword,
            createdAt = now,
            updatedAt = now,
            deletedAt = null,
            enabled = true
        )

        userRepository.save(entity)

        return entity
    }
}