package com.example.keycloakjwt.security;

import com.example.keycloakjwt.api.SecureController;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = SecurityIntegrationTest.TestApp.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "app.security.accepted-issuers[0]=https://keycloak.example.com/realms/platform"
})
class SecurityIntegrationTest {

    private static final String ISSUER = "https://keycloak.example.com/realms/platform";
    private static final String KID = "kid-1";

    @Autowired
    private MockMvc mockMvc;

    @MockBean
    private KeycloakJwksPublicKeyProvider publicKeyProvider;

    @Test
    void returns200WhenSignatureIsValid() throws Exception {
        KeyPair pair = JwtTestUtils.generateRsaKeyPair();
        String token = JwtTestUtils.signToken(pair.getPrivate(), KID, ISSUER, Instant.now());

        when(publicKeyProvider.getPublicKey(ISSUER, KID))
                .thenReturn((RSAPublicKey) pair.getPublic());

        mockMvc.perform(get("/api/secure")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk());
    }

    @Test
    void returns401WhenSignatureValidationFails() throws Exception {
        KeyPair signingPair = JwtTestUtils.generateRsaKeyPair();
        KeyPair wrongVerificationPair = JwtTestUtils.generateRsaKeyPair();

        String token = JwtTestUtils.signToken(signingPair.getPrivate(), KID, ISSUER, Instant.now());

        when(publicKeyProvider.getPublicKey(ISSUER, KID))
                .thenReturn((RSAPublicKey) wrongVerificationPair.getPublic());

        mockMvc.perform(get("/api/secure")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isUnauthorized());
    }

    @SpringBootApplication
    @Import({
            SecurityBeansConfig.class,
            SecurityConfig.class,
            IssuerAwareKeycloakJwtDecoder.class,
            SecureController.class
    })
    static class TestApp {
    }
}
