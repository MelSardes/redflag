# Multi-stage frontend.backend.Dockerfile for backend (build with Gradle, run with a slim JRE)
FROM gradle:9-jdk25 AS builder
WORKDIR /home/gradle/project
# Copy the backend sources
COPY backend/ ./backend/
WORKDIR /home/gradle/project/backend
# Build the application (skip tests to speed up image builds)
RUN gradle build -x test --no-daemon

# Runtime image
FROM eclipse-temurin:25-jre-alpine
WORKDIR /app
# Copy the fat/uber jar produced by the Gradle build
COPY --from=builder /home/gradle/project/backend/build/libs/*.jar app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "/app/app.jar"]

