package com.fm.auth_api.shared.crypto;

import com.fm.auth_api.shared.config.JwtConfig;
import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

@Component
public class RsaKeyProvider {

    private final JwtConfig config;
    private KeyPair keyPair;
    private RSAPublicKey publicKey;
    private RSAPrivateKey privateKey;

    public RsaKeyProvider(JwtConfig config) {
        this.config = config;
    }

    @PostConstruct
    public void init() {
        try {
            if (config.getKey().isGenerateOnStart()) {
                KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
                gen.initialize(2048);
                this.keyPair = gen.generateKeyPair();
                this.publicKey = (RSAPublicKey) keyPair.getPublic();
                this.privateKey = (RSAPrivateKey) keyPair.getPrivate();
                return;
            }

            String publicKeyPem = config.getKey().getPublicKey();
            String privateKeyPem = config.getKey().getPrivateKey();

            if (isNotBlank(publicKeyPem)) {
                this.publicKey = loadPublicKey(publicKeyPem);
            }

            if (isNotBlank(privateKeyPem)) {
                this.privateKey = loadPrivateKey(privateKeyPem);
            }

            if (this.publicKey == null && this.privateKey == null) {
                throw new IllegalStateException("Nenhuma chave RSA configurada e geração desabilitada");
            }

            if (this.publicKey == null && this.privateKey != null) {
                KeyFactory kf = KeyFactory.getInstance("RSA");
                RSAPrivateCrtKey priv = (RSAPrivateCrtKey) this.privateKey;
                RSAPublicKeySpec pubSpec = new RSAPublicKeySpec(priv.getModulus(), priv.getPublicExponent());
                this.publicKey = (RSAPublicKey) kf.generatePublic(pubSpec);
            }

        } catch (Exception e) {
            throw new IllegalStateException("Falha ao inicializar chaves RSA", e);
        }
    }

    private boolean isNotBlank(String s) {
        return s != null && !s.trim().isEmpty();
    }

    private RSAPublicKey loadPublicKey(String pemOrPath) throws Exception {
        String content = readPemOrEnv(pemOrPath);
        byte[] decoded = decodePem(content);
        X509EncodedKeySpec spec = new X509EncodedKeySpec(decoded);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return (RSAPublicKey) kf.generatePublic(spec);
    }

    private RSAPrivateKey loadPrivateKey(String pemOrPath) throws Exception {
        String content = readPemOrEnv(pemOrPath);
        byte[] decoded = decodePem(content);
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(decoded);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return (RSAPrivateKey) kf.generatePrivate(spec);
    }

    private String readPemOrEnv(String value) throws IOException {
        if (value.startsWith("file:")) {
            String path = value.substring("file:".length());
            return Files.readString(Paths.get(path), StandardCharsets.UTF_8);
        }
        if (value.contains("-----BEGIN")) {
            return value;
        }
        return value;
    }

    private byte[] decodePem(String pem) {
        String normalized = pem
                .replaceAll("-----BEGIN [A-Z ]+-----", "")
                .replaceAll("-----END [A-Z ]+-----", "")
                .replaceAll("\\s", "");
        return Base64.getDecoder().decode(normalized);
    }

    public RSAPrivateKey getPrivateKey() {
        return this.privateKey;
    }

    public RSAPublicKey getPublicKey() {
        return this.publicKey;
    }

    public String getPublicKeyPem() {
        if (publicKey == null) return null;
        byte[] encoded = publicKey.getEncoded();
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(encoded);
        return "-----BEGIN PUBLIC KEY-----\n" + base64 + "\n-----END PUBLIC KEY-----\n";
    }
}
