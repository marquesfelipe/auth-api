package com.fm.auth_api.shared.jwt;


import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.fm.auth_api.shared.config.JwtConfig;
import com.fm.auth_api.shared.crypto.RsaKeyProvider;
import com.fm.auth_api.features.user.model.Role;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;

@Service
public class JwtService {
    private final JwtConfig config;
    private final Algorithm algorithm;

    public JwtService(JwtConfig config, RsaKeyProvider keyProvider) {
        this.config = config;
        this.algorithm = Algorithm.RSA256(keyProvider.getPublicKey(), keyProvider.getPrivateKey());
    }

    public String generateToken(String subject, String email, Set<Role> roles) {
        Instant now = Instant.now();
        Instant exp = now.plusSeconds(config.getExpiresMinutes() * 60L);

        List<String> roleNames = roles.stream().map(Role::getName).toList();

        return JWT.create()
                .withIssuer(config.getIssuer())
                .withAudience(config.getAudience())
                .withSubject(subject)
                .withClaim("email", email)
                .withClaim("roles", roleNames)
                .withIssuedAt(Date.from(now))
                .withExpiresAt(Date.from(exp))
                .sign(algorithm);
    }
}

