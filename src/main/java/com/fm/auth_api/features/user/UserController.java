package com.fm.auth_api.features.user;


import com.fm.auth_api.features.user.model.RegisterRequest;
import com.fm.auth_api.features.user.model.UpdateRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/users")
@Validated
public class UserController {


    private final UserService userService;

    public UserController(UserService userService) {
        this.userService = userService;
    }

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody RegisterRequest req) {
        var user = userService.register(req.name(), req.email(), req.password(), req.roles());
        return ResponseEntity.ok(user);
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

