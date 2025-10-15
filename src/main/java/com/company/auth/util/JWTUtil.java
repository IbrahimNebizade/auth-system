package com.company.auth.util;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.security.Key;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;

import static io.jsonwebtoken.SignatureAlgorithm.HS256;

@Component
@Slf4j
public class JWTUtil {

    private String SECRET_KEY = "mysecretkeymysecretkeymysecretkey";

    private Long ACCESS_TOKEN_MS = 3 * 60 * 1000L;

    private Long REFRESH_TOKEN_MS = 6 * 60 * 1000L;

    private Key key() {
        return Keys.hmacShaKeyFor(Objects.requireNonNull(SECRET_KEY).getBytes());
    }

    public String generateAccessToken(String username, Map<String, Object> claims) {
        JwtBuilder builder = Jwts.builder()
                .setSubject(username)
                .setIssuedAt(new Date())
                .signWith(key(), HS256)
                .setExpiration(new Date(System.currentTimeMillis() + ACCESS_TOKEN_MS));

        if (claims != null && !claims.isEmpty()) {
            builder.addClaims(claims);
        }
        return builder.compact();
    }

    public String generateRefreshToken(String username) {
        return Jwts.builder()
                .setSubject(username)
                .setIssuedAt(new Date())
                .signWith(key(), HS256)
                .setExpiration(new Date(System.currentTimeMillis() + REFRESH_TOKEN_MS))
                .compact();
    }

    public boolean validate(String token) {
        try {
            Jwts.parserBuilder().setSigningKey(key()).build().parseClaimsJws(token);
            return true;
        } catch (ExpiredJwtException e) {
            log.warn("JWT expired: {}", e.getMessage());
        } catch (JwtException e) {
            log.warn("JWT validation failed: {}", e.getMessage());
        } catch (Exception e) {
            log.error("Unexpected error while validating JWT", e);
        }
        return false;
    }

    public Claims extractAllClaims(String token) {
        try {
            return Jwts.parserBuilder().setSigningKey(key()).build().parseClaimsJws(token).getBody();
        } catch (JwtException e) {
            log.warn("Cannot extract claims from token: {}", e.getMessage());
            return null;
        }
    }

    public String extractUsername(String token) {
        Claims claims = extractAllClaims(token);
        return claims != null ? claims.getSubject() : null;
    }

    /**
     * Tries to extract roles from claim "roles".
     * roles can be: comma separated String OR Collection<String>
     */
    @SuppressWarnings("unchecked")
    public List<String> extractRoles(String token) {
        Claims claims = extractAllClaims(token);
        if (claims == null) return Collections.emptyList();

        Object rolesObj = claims.get("roles");
        if (rolesObj == null) return Collections.emptyList();

        if (rolesObj instanceof Collection) {
            return ((Collection<?>) rolesObj).stream()
                    .map(Object::toString)
                    .collect(Collectors.toList());
        } else {
            // assume comma separated string
            return Arrays.stream(rolesObj.toString().split(","))
                    .map(String::trim)
                    .filter(s -> !s.isEmpty())
                    .collect(Collectors.toList());
        }
    }
}

