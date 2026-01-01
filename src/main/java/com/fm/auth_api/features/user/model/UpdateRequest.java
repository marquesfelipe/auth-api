package com.fm.auth_api.features.user.model;

import jakarta.validation.constraints.Email;

import java.util.Set;

public record UpdateRequest(String name,
                             @Email String email,
                             String newPassword,
                             Set<String> roles) {
}
