package com.fm.auth_api.controller;



import com.fm.auth_api.crypto.RsaKeyProvider;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.math.BigInteger;
import java.util.Base64;
import java.util.Map;

@RestController
public class KeyController {

    private final RsaKeyProvider keyProvider;

    public KeyController(RsaKeyProvider keyProvider) {
        this.keyProvider = keyProvider;
    }

    @GetMapping(value = "/api/auth/public-key", produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> getPublicKeyPem() {
        return ResponseEntity.ok(keyProvider.getPublicKeyPem());
    }

    @GetMapping(value = "/.well-known/jwks.json", produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<?> getJwks() {
        var pub = keyProvider.getPublicKey();
        // n e e em Base64URL sem padding
        String n = base64Url(pub.getModulus());
        String e = base64Url(pub.getPublicExponent());

        var jwk = Map.of(
                "kty", "RSA",
                "alg", "RS256",
                "use", "sig",
                "n", n,
                "e", e,
                "kid", "default"
        );
        var jwks = Map.of("keys", java.util.List.of(jwk));
        return ResponseEntity.ok(jwks);
    }

    private String base64Url(BigInteger value) {
        byte[] bytes = toUnsignedBytes(value);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private byte[] toUnsignedBytes(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes[0] == 0) {
            byte[] tmp = new byte[bytes.length - 1];
            System.arraycopy(bytes, 1, tmp, 0, tmp.length);
            return tmp;
        }
        return bytes;
    }
}

