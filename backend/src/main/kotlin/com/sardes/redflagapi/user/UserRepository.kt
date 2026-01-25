package com.sardes.redflagapi.user

import kotlinx.coroutines.reactor.awaitSingle
import kotlinx.coroutines.reactor.awaitSingleOrNull
import org.springframework.data.r2dbc.core.R2dbcEntityTemplate
import org.springframework.data.r2dbc.repository.R2dbcRepository
import org.springframework.stereotype.Repository

@Repository
class UserRepository(
    private val entityTemplate: R2dbcEntityTemplate,
) {
    suspend fun save(userEntity: UserEntity): Boolean {
        entityTemplate.insert(userEntity).awaitSingleOrNull()

        return true
    }
}