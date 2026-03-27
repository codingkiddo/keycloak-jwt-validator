package com.example.keycloakjwt.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.security.interfaces.RSAPublicKey;
import java.text.ParseException;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.Set;

@Component
public class IssuerAwareKeycloakJwtDecoder implements JwtDecoder {

    private final Set<String> acceptedIssuers;
    private final KeycloakJwksPublicKeyProvider publicKeyProvider;

    public IssuerAwareKeycloakJwtDecoder(KeycloakJwtProperties properties,
                                         KeycloakJwksPublicKeyProvider publicKeyProvider) {
        this.acceptedIssuers = properties.normalizedAcceptedIssuers();
        this.publicKeyProvider = publicKeyProvider;
    }

    @Override
    public Jwt decode(String token) throws JwtException {
        SignedJWT signedJwt = parse(token);

        String issuer = extractIssuer(signedJwt);
        if (!acceptedIssuers.contains(issuer)) {
            throw new BadJwtException("Untrusted issuer: " + issuer);
        }

        String kid = signedJwt.getHeader().getKeyID();
        if (!StringUtils.hasText(kid)) {
            throw new BadJwtException("Missing kid in JWT header");
        }

        assertSupportedAlgorithm(signedJwt);

        RSAPublicKey publicKey = publicKeyProvider.getPublicKey(issuer, kid);

        if (!verifySignature(signedJwt, publicKey)) {
            throw new BadJwtException("Invalid token signature");
        }

        Jwt jwt = toSpringJwt(token, signedJwt);

        OAuth2TokenValidator<Jwt> validator = JwtValidators.createDefaultWithIssuer(issuer);
        var result = validator.validate(jwt);
        if (result.hasErrors()) {
            throw new JwtValidationException("JWT validation failed", result.getErrors());
        }

        return jwt;
    }

    private SignedJWT parse(String token) {
        try {
            return SignedJWT.parse(token);
        } catch (ParseException ex) {
            throw new BadJwtException("Malformed JWT", ex);
        }
    }

    private String extractIssuer(SignedJWT signedJwt) {
        try {
            String issuer = signedJwt.getJWTClaimsSet().getIssuer();
            if (!StringUtils.hasText(issuer)) {
                throw new BadJwtException("Missing iss claim");
            }
            return KeycloakJwtProperties.normalizeIssuer(issuer);
        } catch (ParseException ex) {
            throw new BadJwtException("Unable to parse JWT claims", ex);
        }
    }

    private void assertSupportedAlgorithm(SignedJWT signedJwt) {
        String alg = signedJwt.getHeader().getAlgorithm() == null
                ? null
                : signedJwt.getHeader().getAlgorithm().getName();

        if (!StringUtils.hasText(alg) || !alg.startsWith("RS")) {
            throw new BadJwtException("Unsupported JWT algorithm: " + alg);
        }
    }

    private boolean verifySignature(SignedJWT signedJwt, RSAPublicKey publicKey) {
        try {
            return signedJwt.verify(new RSASSAVerifier(publicKey));
        } catch (JOSEException ex) {
            throw new BadJwtException("Failed during signature verification", ex);
        }
    }

    private Jwt toSpringJwt(String token, SignedJWT signedJwt) {
        try {
            Map<String, Object> headers = signedJwt.getHeader().toJSONObject();
            Map<String, Object> claims = signedJwt.getJWTClaimsSet().getClaims();

            Jwt.Builder builder = Jwt.withTokenValue(token)
                    .headers(h -> h.putAll(headers))
                    .claims(c -> c.putAll(claims));

            Instant issuedAt = toInstant(signedJwt.getJWTClaimsSet().getIssueTime());
            Instant expiresAt = toInstant(signedJwt.getJWTClaimsSet().getExpirationTime());
            Instant notBefore = toInstant(signedJwt.getJWTClaimsSet().getNotBeforeTime());

            if (issuedAt != null) {
                builder.issuedAt(issuedAt);
            }
            if (expiresAt != null) {
                builder.expiresAt(expiresAt);
            }
            if (notBefore != null) {
                builder.notBefore(notBefore);
            }

            return builder.build();
        } catch (ParseException ex) {
            throw new BadJwtException("Unable to convert JWT", ex);
        }
    }

    private Instant toInstant(Date date) {
        return date == null ? null : date.toInstant();
    }
}
