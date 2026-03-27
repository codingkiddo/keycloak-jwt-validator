package com.example.keycloakjwt.security;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.web.client.RestTemplateBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.client.RestTemplate;

@Configuration
@EnableConfigurationProperties(KeycloakJwtProperties.class)
public class SecurityBeansConfig {

    @Bean
    RestTemplate jwksRestTemplate(
            RestTemplateBuilder builder,
            KeycloakJwtProperties properties,
            SslBundles sslBundles
    ) {
        return builder
                .sslBundle(sslBundles.getBundle("keycloak-jwks"))
                .connectTimeout(properties.getConnectTimeout())
                .readTimeout(properties.getReadTimeout())
                .build();
    }
}