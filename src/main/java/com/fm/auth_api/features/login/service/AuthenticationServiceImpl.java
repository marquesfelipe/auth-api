package com.fm.auth_api.features.login.service;

import com.fm.auth_api.features.login.model.TokenResponse;
import com.fm.auth_api.features.user.UserService;
import com.fm.auth_api.shared.jwt.JwtService;
import org.jspecify.annotations.NonNull;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

@Service
public class AuthenticationServiceImpl implements AuthenticationService {

    private final UserService userService;
    private final AuthenticationManager authManager;
    private final JwtService jwtService;

    public AuthenticationServiceImpl(UserService userService, AuthenticationManager authManager, JwtService jwtService) {
        this.userService = userService;
        this.authManager = authManager;
        this.jwtService = jwtService;
    }

    @Override
    public TokenResponse login(String authHeader) {
        final String[] values = extractValuesFromAuthHeader(authHeader);
        String username = values[0];
        String password = values[1];
        var token = new UsernamePasswordAuthenticationToken(username,password);
        authManager.authenticate(token);
        var u = userService.findByEmail(username);
        var jwt = jwtService.generateToken(u.getId().toString(), u.getEmail(), u.getRoles());
        return new TokenResponse(jwt);
    }

    private static String @NonNull [] extractValuesFromAuthHeader(String authHeader) {
        String base64Credentials = authHeader.substring("Basic ".length()).trim();
        byte[] credDecoded = Base64.getDecoder().decode(base64Credentials);
        String credentials = new String(credDecoded, StandardCharsets.UTF_8);
        return credentials.split(":", 2);
    }
}

