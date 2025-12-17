# ---------- STAGE 1: build ----------
FROM eclipse-temurin:17-jdk AS builder
WORKDIR /app

COPY gradlew gradlew.bat settings.gradle* build.gradle* ./
COPY gradle ./gradle

RUN chmod +x gradlew
RUN ./gradlew --no-daemon --version

COPY src ./src

RUN ./gradlew --no-daemon clean bootJar -x test

# ---------- STAGE 2: runtime ----------
# 17-jdk arm64
FROM eclipse-temurin:17-jdk
WORKDIR /app

COPY --from=builder /app/build/libs/*.jar app.jar

ENV SPRING_PROFILES_ACTIVE=docker

EXPOSE 8080

ENTRYPOINT ["java", "-jar", "/app/app.jar"]
