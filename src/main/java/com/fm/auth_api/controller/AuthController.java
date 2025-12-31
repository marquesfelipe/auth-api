package com.fm.auth_api.controller;



import com.fm.auth_api.jwt.JwtService;
import com.fm.auth_api.user.UserService;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;

import java.util.Set;

@RestController
@RequestMapping("/api/auth")
@Validated
public class AuthController {

    private record RegisterRequest(@NotBlank String name,
                                   @Email @NotBlank String email,
                                   @NotBlank String password,
                                   Set<String> roles) {}
    private record LoginRequest(@Email @NotBlank String email,
                                @NotBlank String password) {}
    private record TokenResponse(String token) {}

    private final UserService userService;
    private final AuthenticationManager authManager;
    private final JwtService jwtService;

    public AuthController(UserService userService, AuthenticationManager authManager, JwtService jwtService) {
        this.userService = userService;
        this.authManager = authManager;
        this.jwtService = jwtService;
    }

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody RegisterRequest req) {
        var user = userService.register(req.name(), req.email(), req.password(), req.roles());
        return ResponseEntity.ok(user);
    }

    @PostMapping("/login")
    public ResponseEntity<TokenResponse> login(@RequestBody LoginRequest req) {
        var token = new UsernamePasswordAuthenticationToken(req.email(), req.password());
        authManager.authenticate(token);
        var u = userService.findByEmail(req.email());
        var jwt = jwtService.generateToken(u.getId().toString(), u.getEmail(), u.getRoles());
        return ResponseEntity.ok(new TokenResponse(jwt));
    }
}
