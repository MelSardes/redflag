package com.sardes.redflagapi

import org.springframework.boot.autoconfigure.SpringBootApplication
import org.springframework.boot.runApplication
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController

@SpringBootApplication
class BackendApplication

fun main(args: Array<String>) {
    runApplication<BackendApplication>(*args)
}

@RestController
class TestController {

    @GetMapping("/health")
    fun health() = "Hello RedFlag"

    @GetMapping("/secure/ping")
    fun ping() = "RedFlag is Responding"
}
