# Keycloak JWT Validator

Spring Boot resource server that:

- accepts only configured issuers
- fetches Keycloak JWKS from `{issuer}/protocol/openid-connect/certs`
- caches keys by `issuer + kid`
- refreshes the JWKS cache on `kid` miss
- validates JWT signatures with RSA keys from `x5c` or `n/e`

## Local end-to-end run

This project is designed to work with the sibling `keycloak-multi-env` package.

### 1. Build the truststore in the Keycloak package

From the `keycloak-multi-env` folder:

```bash
./generate-certs.sh
./create-truststore.sh
```

### 2. Build and run this app

From this folder:

```bash
mvn clean package
java \
  -Djavax.net.ssl.trustStore="$(cd ../keycloak-multi-env && pwd)/truststore.jks" \
  -Djavax.net.ssl.trustStorePassword=changeit \
  -jar target/keycloak-jwt-validator-1.0.0.jar
```

### 3. Fetch a token

```bash
TOKEN=$(curl -s --cacert ../keycloak-multi-env/nginx/certs/auth-dev.local.crt -X POST \
  https://auth-dev.local/realms/platform/protocol/openid-connect/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "client_id=spring-app" \
  -d "client_secret=dev-secret" \
  -d "grant_type=password" \
  -d "username=alice" \
  -d "password=alice123" | jq -r .access_token)
```

### 4. Call the secured endpoint

```bash
curl -i \
  -H "Authorization: Bearer $TOKEN" \
  http://localhost:8080/api/secure
```

Expected: `HTTP/1.1 200`
