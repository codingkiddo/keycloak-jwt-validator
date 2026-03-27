package com.example.keycloakjwt.api;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
public class SecureController {

    @GetMapping("/api/secure")
    public Map<String, Object> secure(@AuthenticationPrincipal Jwt jwt) {
        return Map.of(
                "sub", jwt.getSubject(),
                "iss", jwt.getIssuer() != null ? jwt.getIssuer().toString() : null,
                "kid", jwt.getHeaders().get("kid")
        );
    }

    @GetMapping("/public/ping")
    public String ping() {
        return "pong";
    }
}
