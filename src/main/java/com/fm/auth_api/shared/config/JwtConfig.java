package com.fm.auth_api.shared.config;


import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@ConfigurationProperties(prefix = "jwt")
public class JwtConfig {
    private String issuer;
    private String audience;
    private int expiresMinutes;
    private KeyConfig key = new KeyConfig();

    public static class KeyConfig {
        private boolean generateOnStart = true;
        private String publicKey;
        private String privateKey;

        public boolean isGenerateOnStart() {
            return generateOnStart;
        }
        public void setGenerateOnStart(boolean generateOnStart) {
            this.generateOnStart = generateOnStart;
        }

        public String getPrivateKey() {
            return privateKey;
        }

        public void setPrivateKey(String privateKey) {
            this.privateKey = privateKey;
        }

        public String getPublicKey() {
            return publicKey;
        }

        public void setPublicKey(String publicKey) {
            this.publicKey = publicKey;
        }
    }

    public String getIssuer() { return issuer; }
    public void setIssuer(String issuer) { this.issuer = issuer; }
    public String getAudience() { return audience; }
    public void setAudience(String audience) { this.audience = audience; }
    public int getExpiresMinutes() { return expiresMinutes; }
    public void setExpiresMinutes(int expiresMinutes) { this.expiresMinutes = expiresMinutes; }
    public KeyConfig getKey() { return key; }
    public void setKey(KeyConfig key) { this.key = key; }
}
