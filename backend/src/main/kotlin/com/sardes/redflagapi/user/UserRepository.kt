package com.sardes.redflagapi.user

import kotlinx.coroutines.reactor.awaitSingle
import kotlinx.coroutines.reactor.awaitSingleOrNull
import org.springframework.data.r2dbc.core.R2dbcEntityTemplate
import org.springframework.data.r2dbc.repository.R2dbcRepository
import org.springframework.data.repository.kotlin.CoroutineCrudRepository
import org.springframework.stereotype.Repository
import java.util.UUID

@Repository
/**
 * Repository facade that mixes manual R2DBC operations with coroutine-based CRUD.
 */
class UserRepository(
    private val entityTemplate: R2dbcEntityTemplate,
    private val coroutineRepository: UserRepositoryR2DBC
) {
    /**
     * Inserts a new user after checking for duplicate emails.
     */
    suspend fun save(userEntity: UserEntity): Boolean {
        // Fail fast if the email is already taken.
        require(!coroutineRepository.existsByEmail(userEntity.email))

        // R2dbcEntityTemplate gives fine-grained control over SQL operations.
        entityTemplate.insert(userEntity).awaitSingleOrNull()

        return true
    }

    /**
     * Looks up a user by email, returning null if not found.
     */
    suspend fun findByEmail(email: String) = coroutineRepository.findByEmail(email)
}

/**
 * Coroutine-friendly Spring Data repository for basic user queries.
 */
interface UserRepositoryR2DBC: CoroutineCrudRepository<UserEntity, UUID> {
    suspend fun findByEmail(email: String): UserEntity?
    suspend fun existsByEmail(email: String): Boolean
}
