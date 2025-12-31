package com.fm.auth_api.controller;


import com.fm.auth_api.user.UserService;
import jakarta.validation.constraints.Email;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;

import java.util.Set;

@RestController
@RequestMapping("/api/users")
@Validated
public class UserController {

    private record UpdateRequest(String name,
                                 @Email String email,
                                 String newPassword,
                                 Set<String> roles) {}

    private final UserService userService;

    public UserController(UserService userService) {
        this.userService = userService;
    }

    @PutMapping("/me")
    public ResponseEntity<?> updateMe(@AuthenticationPrincipal UserDetails principal,
                                      @RequestBody UpdateRequest req) {
        var current = userService.findByEmail(principal.getUsername());
        var updated = userService.update(current.getId(), req.name(), req.email(), req.newPassword(), req.roles());
        return ResponseEntity.ok(updated);
    }

    @GetMapping("/me")
    public ResponseEntity<?> me(@AuthenticationPrincipal UserDetails principal) {
        var current = userService.findByEmail(principal.getUsername());
        return ResponseEntity.ok(current);
    }
}

