package com.sardes.redflagapi.user

import jakarta.annotation.Nullable
import org.jetbrains.annotations.NotNull

data class UserRegistrationDto(
    val email: String,
//    val bio: String?,
    val password: String
)
