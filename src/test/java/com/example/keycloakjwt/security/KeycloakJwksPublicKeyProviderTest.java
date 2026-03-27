package com.example.keycloakjwt.security;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.ExpectedCount;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

import java.io.ByteArrayInputStream;
import java.security.KeyPair;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class KeycloakJwksPublicKeyProviderTest {

    private static final String ISSUER = "https://keycloak.example.com/realms/platform";
    private static final String JWKS_URL = ISSUER + "/protocol/openid-connect/certs";

    private static final String X5C_CERT = "MIIC+jCCAeKgAwIBAgIUcwcD86F/R6NvSp8q6KJ271WX7YAwDQYJKoZIhvcNAQELBQAwNzELMAkGA1UEBhMCVVMxDTALBgNVBAoMBFRlc3QxGTAXBgNVBAMMEHRlc3QuZXhhbXBsZS5jb20wHhcNMjYwMzI1MDQwOTIyWhcNMjcwMzI2MDQwOTIyWjA3MQswCQYDVQQGEwJVUzENMAsGA1UECgwEVGVzdDEZMBcGA1UEAwwQdGVzdC5leGFtcGxlLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJi3nQiLOo8jMVlHNODO/QbRKhJMveTkc+WZAcXTy7CgR+qORp7TP8glDyKwgcpsHAmo3lXvzDshL2rVn5gDWIlcvDYfaZsXOdw9ZvydE7hblJpT1R/VDSHCp7epiXmEhsOwS27PXFGCsC5cYqtu2rXdi7rypGDiy/GXCY2xC9DoB9qHkQ7ULRjHLTCX5gB7EHHffZJjnDo4681kfrxei5uyFWsz2yLvDNSLvlf+UjhGncgUs5AtWPjIF7OM+14sJYCl/e8uyMcocy//8aelbLIDqjg2vg2/ypl4DNXVcHSEDRJ51aY1Mz+qoVANoxKq7nk8C3mPFrSC1GxX/4Gn+x8CAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAjxoH+FAAL2wms2I5DV4h5zWKhgMedDEYl7iQebn5piZo9w128RU/0CJX4YBceD0vlbU4CwMYcJt68hkhc9HYMsRaw6oBofWOV/EvZrvJhE6kwpBrRT7ZpeK38o+FRh55SHi+OhklPQHrrKxHO9jdjhoH4On/4as/jqYjX+McfHGmYzqCZBFhyxF3rn3j5m8R//tXilXdBYyEvGVa7ern1kcPf2EyYUhpIN0kVvky7xU3Dwaxcr7oYFnwOkSwskhMiVuVov3dRFxt+05HbNZGprK0g1noGjs8LW2nzTd7xHty2ZjUAg3SwzabcAZ2sUSNi11/6m1F8ADeILyqfsV9bA==";

    private RestTemplate restTemplate;
    private MockRestServiceServer server;
    private KeycloakJwksPublicKeyProvider provider;

    @BeforeEach
    void setUp() {
        restTemplate = new RestTemplate();
        server = MockRestServiceServer.bindTo(restTemplate).build();

        KeycloakJwtProperties properties = new KeycloakJwtProperties();
        properties.setJwksCacheTtl(Duration.ofMinutes(30));

        provider = new KeycloakJwksPublicKeyProvider(restTemplate, properties);
    }

    @Test
    void loadsPublicKeyFromModulusAndExponentAndCachesByKid() {
        KeyPair keyPair = JwtTestUtils.generateRsaKeyPair();
        RSAPublicKey expected = (RSAPublicKey) keyPair.getPublic();

        server.expect(ExpectedCount.once(), requestTo(JWKS_URL))
                .andRespond(withSuccess(
                        JwtTestUtils.rsaJwksJson("kid-1", expected),
                        MediaType.APPLICATION_JSON
                ));

        RSAPublicKey actual1 = provider.getPublicKey(ISSUER, "kid-1");
        RSAPublicKey actual2 = provider.getPublicKey(ISSUER, "kid-1");

        assertThat(actual1.getModulus()).isEqualTo(expected.getModulus());
        assertThat(actual1.getPublicExponent()).isEqualTo(expected.getPublicExponent());
        assertThat(actual2.getModulus()).isEqualTo(expected.getModulus());

        server.verify();
    }

    @Test
    void loadsPublicKeyFromX5c() throws Exception {
        server.expect(ExpectedCount.once(), requestTo(JWKS_URL))
                .andRespond(withSuccess(
                        JwtTestUtils.x5cJwksJson("kid-x5c", X5C_CERT),
                        MediaType.APPLICATION_JSON
                ));

        RSAPublicKey actual = provider.getPublicKey(ISSUER, "kid-x5c");

        byte[] der = Base64.getDecoder().decode(X5C_CERT);
        X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(der));
        RSAPublicKey expected = (RSAPublicKey) cert.getPublicKey();

        assertThat(actual.getModulus()).isEqualTo(expected.getModulus());
        assertThat(actual.getPublicExponent()).isEqualTo(expected.getPublicExponent());

        server.verify();
    }

    @Test
    void refreshesCacheWhenKidIsMissing() {
        KeyPair oldPair = JwtTestUtils.generateRsaKeyPair();
        KeyPair newPair = JwtTestUtils.generateRsaKeyPair();

        RSAPublicKey oldKey = (RSAPublicKey) oldPair.getPublic();
        RSAPublicKey newKey = (RSAPublicKey) newPair.getPublic();

        server.expect(ExpectedCount.once(), requestTo(JWKS_URL))
                .andRespond(withSuccess(
                        JwtTestUtils.rsaJwksJson("kid-old", oldKey),
                        MediaType.APPLICATION_JSON
                ));

        server.expect(ExpectedCount.once(), requestTo(JWKS_URL))
                .andRespond(withSuccess(
                        JwtTestUtils.rsaJwksJson("kid-old", oldKey, "kid-new", newKey),
                        MediaType.APPLICATION_JSON
                ));

        RSAPublicKey first = provider.getPublicKey(ISSUER, "kid-old");
        RSAPublicKey second = provider.getPublicKey(ISSUER, "kid-new");

        assertThat(first.getModulus()).isEqualTo(oldKey.getModulus());
        assertThat(second.getModulus()).isEqualTo(newKey.getModulus());

        server.verify();
    }
}
