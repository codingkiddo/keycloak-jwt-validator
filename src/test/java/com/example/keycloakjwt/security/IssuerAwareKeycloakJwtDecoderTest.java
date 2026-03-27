package com.example.keycloakjwt.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;

import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class IssuerAwareKeycloakJwtDecoderTest {

    private static final String ISSUER = "https://keycloak.example.com/realms/platform";
    private static final String KID = "kid-1";

    @Mock
    private KeycloakJwksPublicKeyProvider publicKeyProvider;

    private IssuerAwareKeycloakJwtDecoder decoder;

    @BeforeEach
    void setUp() {
        KeycloakJwtProperties properties = new KeycloakJwtProperties();
        properties.setAcceptedIssuers(List.of(ISSUER));
        decoder = new IssuerAwareKeycloakJwtDecoder(properties, publicKeyProvider);
    }

    @Test
    void acceptsTokenFromTrustedIssuerWithValidSignature() {
        KeyPair keyPair = JwtTestUtils.generateRsaKeyPair();
        String token = JwtTestUtils.signToken(keyPair.getPrivate(), KID, ISSUER, Instant.now());

        when(publicKeyProvider.getPublicKey(ISSUER, KID))
                .thenReturn((RSAPublicKey) keyPair.getPublic());

        Jwt jwt = decoder.decode(token);

        assertThat(jwt.getIssuer().toString()).isEqualTo(ISSUER);
        assertThat(jwt.getSubject()).isEqualTo("user-123");
        assertThat(jwt.getHeaders().get("kid")).isEqualTo(KID);
    }

    @Test
    void rejectsUntrustedIssuerBeforeLookingUpKeys() {
        KeyPair keyPair = JwtTestUtils.generateRsaKeyPair();
        String token = JwtTestUtils.signToken(
                keyPair.getPrivate(),
                KID,
                "https://evil.example.com/realms/other",
                Instant.now()
        );

        assertThatThrownBy(() -> decoder.decode(token))
                .isInstanceOf(BadJwtException.class)
                .hasMessageContaining("Untrusted issuer");

        verifyNoInteractions(publicKeyProvider);
    }

    @Test
    void rejectsTokenWhenSignatureValidationFails() {
        KeyPair signingPair = JwtTestUtils.generateRsaKeyPair();
        KeyPair wrongVerificationPair = JwtTestUtils.generateRsaKeyPair();

        String token = JwtTestUtils.signToken(signingPair.getPrivate(), KID, ISSUER, Instant.now());

        when(publicKeyProvider.getPublicKey(ISSUER, KID))
                .thenReturn((RSAPublicKey) wrongVerificationPair.getPublic());

        assertThatThrownBy(() -> decoder.decode(token))
                .isInstanceOf(BadJwtException.class)
                .hasMessageContaining("Invalid token signature");
    }
}
