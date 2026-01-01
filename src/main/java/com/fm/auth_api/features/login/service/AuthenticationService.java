package com.fm.auth_api.features.login.service;

import com.fm.auth_api.features.login.model.TokenResponse;

public interface AuthenticationService {


    TokenResponse login ( String authHeader);
}
