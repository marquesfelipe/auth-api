package com.fm.auth_api.features.user.model;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;

import java.util.Set;

public record RegisterRequest(@NotBlank String name,
                               @Email @NotBlank String email,
                               @NotBlank String password,
                               Set<String> roles) {}