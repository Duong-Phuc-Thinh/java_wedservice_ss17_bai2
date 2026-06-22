package com.example.ss17jwt.dto;

import java.util.List;

public record LoginResponse(
    String tokenType,
    String accessToken,
    String username,
    List<String> roles,
    long expiresInMs
) {
}
