package com.fm.auth_api.shared.crypto;


import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;
import com.fm.auth_api.shared.config.JwtConfig;

import java.security.*;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;

@Component
public class RsaKeyProvider {
    private final JwtConfig config;
    private KeyPair keyPair;

    public RsaKeyProvider(JwtConfig config) {
        this.config = config;
    }

    @PostConstruct
    public void init() {
        if (config.getKey().isGenerateOnStart()) {
            try {
                KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
                gen.initialize(2048);
                this.keyPair = gen.generateKeyPair();
            } catch (Exception e) {
                throw new IllegalStateException("Falha ao gerar par de chaves RSA", e);
            }
        } else {
            throw new IllegalStateException("Carregamento de chave externa não implementado");
        }
    }

    public RSAPrivateKey getPrivateKey() {
        return (RSAPrivateKey) keyPair.getPrivate();
    }

    public RSAPublicKey getPublicKey() {
        return (RSAPublicKey) keyPair.getPublic();
    }

    public String getPublicKeyPem() {
        byte[] encoded = getPublicKey().getEncoded();
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(encoded);
        return "-----BEGIN PUBLIC KEY-----\n" + base64 + "\n-----END PUBLIC KEY-----\n";
    }
}
