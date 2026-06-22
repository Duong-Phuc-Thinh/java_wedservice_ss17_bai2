package com.example.ss17jwt.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.UnsupportedJwtException;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SecurityException;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.Date;
import java.util.List;
import javax.crypto.SecretKey;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

@Component
public class JwtTokenProvider {

    private final SecretKey signingKey;
    private final long expirationMs;

    public JwtTokenProvider(
        @Value("${app.jwt.secret}") String secret,
        @Value("${app.jwt.expiration-ms}") long expirationMs
    ) {
        this.signingKey = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.expirationMs = expirationMs;
    }

    public String generateToken(String username, Collection<String> roles) {
        Date now = new Date();
        Date expiration = new Date(now.getTime() + expirationMs);

        return Jwts.builder()
            .subject(username)
            .claim("roles", roles)
            .issuedAt(now)
            .expiration(expiration)
            .signWith(signingKey)
            .compact();
    }

    public boolean validateToken(String token, UserDetails userDetails) {
        if (userDetails == null) {
            throw new JwtValidationException("Khong tim thay thong tin nguoi dung de xac thuc JWT");
        }

        Claims claims = parseClaims(token);
        String username = claims.getSubject();
        return username != null && username.equals(userDetails.getUsername());
    }

    public String getUsernameFromJWT(String token) {
        return parseClaims(token).getSubject();
    }

    public List<String> getRolesFromJWT(String token) {
        Object roles = parseClaims(token).get("roles");
        if (!(roles instanceof Collection<?> roleClaims)) {
            return List.of();
        }

        return roleClaims.stream()
            .map(String::valueOf)
            .toList();
    }

    public List<GrantedAuthority> getAuthoritiesFromJWT(String token) {
        return getRolesFromJWT(token).stream()
            .map(SimpleGrantedAuthority::new)
            .map(GrantedAuthority.class::cast)
            .toList();
    }

    public long getExpirationMs() {
        return expirationMs;
    }

    private Claims parseClaims(String token) {
        try {
            return Jwts.parser()
                .verifyWith(signingKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();
        } catch (ExpiredJwtException ex) {
            throw new JwtValidationException("JWT da het han", ex);
        } catch (UnsupportedJwtException ex) {
            throw new JwtValidationException("JWT khong duoc ho tro", ex);
        } catch (MalformedJwtException ex) {
            throw new JwtValidationException("JWT sai dinh dang", ex);
        } catch (SecurityException ex) {
            throw new JwtValidationException("Chu ky JWT khong hop le", ex);
        } catch (IllegalArgumentException ex) {
            throw new JwtValidationException("JWT trong hoac khong hop le", ex);
        } catch (JwtException ex) {
            throw new JwtValidationException("JWT khong hop le", ex);
        }
    }
}
