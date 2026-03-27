package com.example.keycloakjwt.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@ConfigurationProperties(prefix = "app.security")
public class KeycloakJwtProperties {

    private List<String> acceptedIssuers = List.of();
    private Duration jwksCacheTtl = Duration.ofMinutes(15);
    private Duration connectTimeout = Duration.ofSeconds(2);
    private Duration readTimeout = Duration.ofSeconds(3);

    public List<String> getAcceptedIssuers() {
        return acceptedIssuers;
    }

    public void setAcceptedIssuers(List<String> acceptedIssuers) {
        this.acceptedIssuers = acceptedIssuers;
    }

    public Duration getJwksCacheTtl() {
        return jwksCacheTtl;
    }

    public void setJwksCacheTtl(Duration jwksCacheTtl) {
        this.jwksCacheTtl = jwksCacheTtl;
    }

    public Duration getConnectTimeout() {
        return connectTimeout;
    }

    public void setConnectTimeout(Duration connectTimeout) {
        this.connectTimeout = connectTimeout;
    }

    public Duration getReadTimeout() {
        return readTimeout;
    }

    public void setReadTimeout(Duration readTimeout) {
        this.readTimeout = readTimeout;
    }

    public Set<String> normalizedAcceptedIssuers() {
        return acceptedIssuers.stream()
                .map(KeycloakJwtProperties::normalizeIssuer)
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }

    public static String normalizeIssuer(String issuer) {
        if (issuer == null) {
            return null;
        }
        String trimmed = issuer.trim();
        if (trimmed.endsWith("/")) {
            return trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    public static String jwksUrlForIssuer(String issuer) {
        return normalizeIssuer(issuer) + "/protocol/openid-connect/certs";
    }
}
