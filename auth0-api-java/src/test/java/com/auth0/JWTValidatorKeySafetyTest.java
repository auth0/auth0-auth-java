package com.auth0;

import com.auth0.exception.VerifyAccessTokenException;
import com.auth0.jwk.JwkProviderBuilder;
import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.auth0.models.AuthOptions;
import com.auth0.models.HttpRequestInfo;
import com.auth0.models.OidcMetadata;
import com.sun.net.httpserver.HttpServer;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.fail;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * A JWKS can contain keys this SDK cannot use (for example {@code AKP} keys for ML-DSA, or key types that do not exist
 * yet). These tests run the real jwks-rsa {@link JwkProviderBuilder} (served over HTTP) and the real
 * {@link JWTValidator} against a JWKS that mixes RSA, AKP and unknown-kty keys in several orders, and check that RS256
 * tokens are still verified, tampered tokens are rejected, and a token pointing at an unusable key is rejected.
 */
public class JWTValidatorKeySafetyTest {

    private static final String DOMAIN = "test-domain.auth0.com";
    private static final String AUDIENCE = "https://api.example.com";
    private static final String ISSUER = "https://test-domain.auth0.com/";
    private static final String JWKS_URI = "https://test-domain.auth0.com/.well-known/jwks.json";

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private HttpServer server;
    private volatile String jwksBody;
    private RSAPublicKey pub;
    private RSAPrivateKey priv;
    private HttpRequestInfo req;

    @Before
    public void start() throws Exception {
        req = new HttpRequestInfo("GET", "https://api.example.com/x", new HashMap<String, String>());
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        KeyPair kp = g.generateKeyPair();
        pub = (RSAPublicKey) kp.getPublic();
        priv = (RSAPrivateKey) kp.getPrivate();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/jwks", ex -> {
            byte[] b = jwksBody.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        server.start();
    }

    @After
    public void stop() {
        server.stop(0);
    }

    private String rsaJwk(String kid) {
        return "{\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\"" + (kid == null ? "" : ",\"kid\":\"" + kid + "\"")
                + ",\"n\":\"" + B64.encodeToString(stripSign(pub.getModulus().toByteArray())) + "\",\"e\":\""
                + B64.encodeToString(stripSign(pub.getPublicExponent().toByteArray())) + "\"}";
    }

    private static byte[] stripSign(byte[] b) {
        return b[0] == 0 ? Arrays.copyOfRange(b, 1, b.length) : b;
    }

    private String akpJwk(String kid) {
        byte[] fake = new byte[1952]; // ML-DSA-65 public key size
        new SecureRandom().nextBytes(fake);
        return "{\"kty\":\"AKP\",\"use\":\"sig\",\"alg\":\"ML-DSA-65\"" + (kid == null ? "" : ",\"kid\":\"" + kid + "\"")
                + ",\"pub\":\"" + B64.encodeToString(fake) + "\"}";
    }

    private String unknownJwk(String kid) {
        return "{\"kty\":\"FOO\",\"use\":\"sig\",\"kid\":\"" + kid + "\",\"x\":\"AAAA\"}";
    }

    private JWTValidator validatorFor(String... keys) throws Exception {
        jwksBody = "{\"keys\":[" + String.join(",", keys) + "]}";
        InMemoryAuthCache<Object> cache = new InMemoryAuthCache<>();
        cache.put(JWTValidator.JWKS_CACHE_PREFIX + JWKS_URI,
                new JwkProviderBuilder(new URL("http://127.0.0.1:" + server.getAddress().getPort() + "/jwks")).build());
        AuthOptions options = new AuthOptions.Builder().domain(DOMAIN).audience(AUDIENCE).cache(cache).build();
        OidcDiscoveryFetcher f = mock(OidcDiscoveryFetcher.class);
        when(f.fetch(anyString())).thenReturn(new OidcMetadata(ISSUER, JWKS_URI));
        return new JWTValidator(options, f);
    }

    private String rs256(String kid) {
        com.auth0.jwt.JWTCreator.Builder b = JWT.create().withIssuer(ISSUER).withAudience(AUDIENCE).withSubject("u")
                .withExpiresAt(new Date(System.currentTimeMillis() + 60000));
        if (kid != null) b.withKeyId(kid);
        return b.sign(Algorithm.RSA256(pub, priv));
    }

    private static String tamper(String token) {
        String[] p = token.split("\\.");
        String payload = new String(Base64.getUrlDecoder().decode(p[1]), StandardCharsets.UTF_8).replace("\"sub\":\"u\"", "\"sub\":\"x\"");
        return p[0] + "." + B64.encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + "." + p[2];
    }

    private List<String[]> orders() {
        String r = rsaJwk("rsa1"), a = akpJwk("akp1"), u = unknownJwk("unk1");
        List<String[]> l = new ArrayList<>();
        l.add(new String[]{r, a, u});
        l.add(new String[]{a, r, u});
        l.add(new String[]{u, a, r});
        l.add(new String[]{a, u, r});
        l.add(new String[]{akpJwk(null), r}); // AKP key without kid before the RSA key
        return l;
    }

    @Test
    public void rs256WithKid_isAcceptedWhenJwksHasUnusableKeys() throws Exception {
        for (String[] keys : orders()) {
            DecodedJWT jwt = validatorFor(keys).validateToken(rs256("rsa1"), req);
            assertThat(jwt.getSubject()).isEqualTo("u");
        }
    }

    @Test
    public void tamperedRs256_isRejectedWhenJwksHasUnusableKeys() throws Exception {
        for (String[] keys : orders()) {
            try {
                validatorFor(keys).validateToken(tamper(rs256("rsa1")), req);
                fail("tampered token accepted");
            } catch (VerifyAccessTokenException expected) {
                // fail closed
            }
        }
    }

    @Test
    public void rs256TokenPointingAtUnknownKty_isRejected() throws Exception {
        String t = rs256("unk1");
        for (String[] keys : orders()) {
            try {
                validatorFor(keys).validateToken(t, req);
                fail("accepted");
            } catch (VerifyAccessTokenException expected) {
                // fail closed
            }
        }
    }

    @Test
    public void rs256TokenPointingAtAkpKey_isRejected() throws Exception {
        String t = rs256("akp1");
        for (String[] keys : orders()) {
            try {
                validatorFor(keys).validateToken(t, req);
                fail("accepted");
            } catch (VerifyAccessTokenException expected) {
                // fail closed
            }
        }
    }

    @Test
    public void rs256WithoutKid_isRejectedWhenJwksHasMoreThanOneKey() throws Exception {
        // jwks-rsa resolves a missing kid only for a single-key JWKS; this is also true for an RSA-only JWKS
        for (String[] keys : orders()) {
            try {
                validatorFor(keys).validateToken(rs256(null), req);
                fail("token without kid accepted");
            } catch (VerifyAccessTokenException expected) {
                // fail closed
            }
        }
    }

    @Test
    public void rs256WithoutKid_isAcceptedWhenJwksHasASingleRsaKey() throws Exception {
        DecodedJWT jwt = validatorFor(rsaJwk("rsa1")).validateToken(rs256(null), req);
        assertThat(jwt.getSubject()).isEqualTo("u");
    }
}
