# Changelog

## [1.0.0-beta.3](https://github.com/auth0/auth0-auth-java/tree/1.0.0-beta.3) (2026-12-17)

**Added**
- Spring Boot 4 support: `auth0-springboot-api` is now built and tested against Spring Boot 4.1.3 (Spring Framework 7, Spring Security 7, Tomcat 11). Spring Boot 3.2+ applications continue to work on their own Spring stack [\#103](https://github.com/auth0/auth0-auth-java/pull/103) ([tanya732](https://github.com/tanya732))

**Security**
- The Spring Boot 4 upgrade addresses CVE-2026-59273, CVE-2026-47885, CVE-2026-59314, CVE-2026-59281, CVE-2026-47889, CVE-2026-59414 and CVE-2026-59373, and moves the Spring-managed `jackson-databind` to 2.21.8 for CVE-2026-110879. Applications on Spring Boot 3 receive these fixes only after upgrading to Spring Boot 4 [\#103](https://github.com/auth0/auth0-auth-java/pull/103) ([tanya732](https://github.com/tanya732))

**Changed**
- Bump `com.fasterxml.jackson.core:jackson-databind` from 2.23.0 to 2.23.1 [\#108](https://github.com/auth0/auth0-auth-java/pull/108) ([dependabot](https://github.com/apps/dependabot))

## [1.0.0-beta.2.2](https://github.com/auth0/auth0-auth-java/tree/1.0.0-beta.2.2) (2026-11-20)

**Security**
- Override Spring Boot managed Tomcat (`tomcat-embed-core`) version to 10.1.61 to address CVE-2026-68525, CVE-2026-68569, CVE-2026-73180 and CVE-2026-68763 [\#92](https://github.com/auth0/auth0-auth-java/pull/92) ([tanya732](https://github.com/tanya732))
- Bump `com.fasterxml.jackson.core:jackson-databind` from 2.22.2 to 2.23.0 to address CVE-2026-110879 [\#90](https://github.com/auth0/auth0-auth-java/pull/90) ([tanya732](https://github.com/tanya732))

## [1.0.0-beta.2.1](https://github.com/auth0/auth0-auth-java/tree/1.0.0-beta.2.1) (2026-09-08)

**Changed**
- Bump `com.fasterxml.jackson.core:jackson-databind` from 2.21.4 to 2.22.2 [\#73](https://github.com/auth0/auth0-auth-java/pull/73) ([tanya732](https://github.com/tanya732))

**Fixed**
- Remove unused `application.yml` file from `auth0-springboot-api` module [\#76](https://github.com/auth0/auth0-auth-java/pull/76) ([tanya732](https://github.com/tanya732))

## [1.0.0-beta.2](https://github.com/auth0/auth0-auth-java/tree/1.0.0-beta.2) (2026-08-17)

**Added**
- Adds support for On-Behalf-Of token exchange - exposes read-only accessors for the RFC 8693 act (actor) claim and the org_id claim on validated tokens. [\#71](https://github.com/auth0/auth0-auth-java/pull/71) ([tanya732](https://github.com/tanya732))

**Changed**
- Fix license name to Apache-2.0 in POM and README [\#67](https://github.com/auth0/auth0-auth-java/pull/67) ([tanya732](https://github.com/tanya732))

**Fixed**
- Fix telemetry configuration so the `Auth0-Client` header is attached to outbound Auth0 calls [\#70](https://github.com/auth0/auth0-auth-java/pull/70) ([tanya732](https://github.com/tanya732))

## [1.0.0-beta.1](https://github.com/auth0/auth0-auth-java/tree/1.0.0-beta.1) (2026-04-09)

**Added**
- Adds support for Multiple Custom Domains [\#21](https://github.com/auth0/auth0-auth-java/pull/21) ([tanya732](https://github.com/tanya732))
- Adds telemetry support [\#34](https://github.com/auth0/auth0-auth-java/pull/34) ([tanya732](https://github.com/tanya732))

**Fixed**
- Comment out application name in properties file [\#30](https://github.com/auth0/auth0-auth-java/pull/30) ([ClementVicart](https://github.com/ClementVicart))

## [1.0.0-beta.0](https://github.com/auth0/auth0-auth-java/tree/1.0.0-beta.0) (2026-03-02)

### Features

- **JWT Bearer Authentication** - Complete Spring Security integration for validating Auth0-issued JWTs.
- **DPoP (Demonstration of Proof-of-Possession) Support** - Built-in support for DPoP token security per [RFC 9449](https://datatracker.ietf.org/doc/html/rfc9449), including proof validation, token binding, and JWK thumbprint verification.
- **Flexible Authentication Modes** - Configure how your API handles token types:
  - `DISABLED` - Accept Bearer tokens only.
  - `ALLOWED` - Accept both Bearer and DPoP tokens (default).
  - `REQUIRED` - Enforce DPoP tokens only.
- **Scope-Based Authorization** - Derive Spring Security authorities from JWT scopes with `SCOPE_` prefix for use with `hasAuthority()`.
- **Custom Claim Access** - Access any JWT claim via `Auth0AuthenticationToken.getClaim(name)` and `getClaims()`.
- **Auto-Configuration** - Minimal setup required; just provide `auth0.domain` and `auth0.audience` properties.
- **WWW-Authenticate Header Generation** - Automatic RFC-compliant error response headers for Bearer and DPoP challenges.
- **Java 8+ Core Module** - The underlying `auth0-api-java` module targets Java 8, enabling use in non-Spring environments.

### Installation

**Gradle**

```groovy
implementation 'com.auth0:auth0-springboot-api:1.0.0-beta.0'
```

**Maven**

```xml
<dependency>
    <groupId>com.auth0</groupId>
    <artifactId>auth0-springboot-api</artifactId>
    <version>1.0.0-beta.0</version>
</dependency>
```

### Basic Usage

**1. Add application properties:**

```yaml
auth0:
  domain: "your-tenant.auth0.com"
  audience: "https://your-api-identifier"
  dpopMode: ALLOWED                  # DISABLED | ALLOWED | REQUIRED
```

**2. Configure Spring Security:**

```java
@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    @Bean
    SecurityFilterChain apiSecurity(HttpSecurity http, Auth0AuthenticationFilter authFilter)
            throws Exception {
        return http
            .csrf(csrf -> csrf.disable())
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/public").permitAll()
                .requestMatchers("/api/protected").authenticated()
                .requestMatchers("/api/admin/**").hasAuthority("SCOPE_admin")
                .anyRequest().permitAll())
            .addFilterBefore(authFilter, UsernamePasswordAuthenticationFilter.class)
            .build();
    }
}
```

**3. Access authenticated user info in your controller:**

```java
@RestController
@RequestMapping("/api")
public class ApiController {

    @GetMapping("/protected")
    public ResponseEntity<Map<String, Object>> protectedEndpoint(Authentication authentication) {
        Auth0AuthenticationToken token = (Auth0AuthenticationToken) authentication;
        return ResponseEntity.ok(Map.of(
            "user", authentication.getName(),
            "email", token.getClaim("email"),
            "scopes", token.getScopes()
        ));
    }
}
```

### Dependencies

| Dependency | Version | Module |
|---|---|---|
| Spring Boot Starter | 3.2.0 | auth0-springboot-api |
| Spring Boot Starter Web | 3.2.0 | auth0-springboot-api |
| Spring Boot Starter Security | 3.2.0 | auth0-springboot-api |
| Jackson Databind | 2.15.2 | auth0-api-java |
| Apache HttpClient | 4.5.14 | auth0-api-java |
| Auth0 java-jwt | 4.5.1 | auth0-api-java |
| Auth0 jwks-rsa | 0.23.0 | auth0-api-java |

**Runtime Requirements:**
- `auth0-springboot-api` — Java 17+
- `auth0-api-java` — Java 8+
