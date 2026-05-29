package com.ecommerce.authservice.controller;

import com.ecommerce.authservice.domain.exception.AuthException;
import com.ecommerce.authservice.dto.request.LoginRequest;
import com.ecommerce.authservice.dto.request.RegisterRequest;
import com.ecommerce.authservice.dto.response.AuthResponse;
import com.ecommerce.authservice.dto.response.UserResponse;
import com.ecommerce.authservice.security.RateLimitService;
import com.ecommerce.authservice.service.AuthService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest(AuthController.class)
@DisplayName("AuthController Unit Tests")
class AuthControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @MockBean
    private AuthService authService;

    @MockBean
    private RateLimitService rateLimitService;

    @Test
    @DisplayName("POST /api/v1/auth/register should return 201 on success")
    void shouldReturn201OnSuccessfulRegistration() throws Exception {
        RegisterRequest req = new RegisterRequest();
        req.setEmail("alice@example.com");
        req.setPassword("P@ssw0rd1!");
        req.setFirstName("Alice");
        req.setLastName("Smith");

        UserResponse response = UserResponse.builder()
                .id(UUID.randomUUID())
                .email("alice@example.com")
                .firstName("Alice")
                .lastName("Smith")
                .createdAt(Instant.now())
                .updatedAt(Instant.now())
                .build();

        when(authService.register(any(RegisterRequest.class))).thenReturn(response);

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.email").value("alice@example.com"))
                .andExpect(jsonPath("$.firstName").value("Alice"));
    }

    @Test
    @DisplayName("POST /api/v1/auth/register should return 400 on invalid email")
    void shouldReturn400OnInvalidEmail() throws Exception {
        RegisterRequest req = new RegisterRequest();
        req.setEmail("not-an-email");
        req.setPassword("P@ssw0rd1!");
        req.setFirstName("Alice");
        req.setLastName("Smith");

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isBadRequest());
    }

    @Test
    @DisplayName("POST /api/v1/auth/register should return 409 on duplicate email")
    void shouldReturn409OnDuplicateEmail() throws Exception {
        RegisterRequest req = new RegisterRequest();
        req.setEmail("existing@example.com");
        req.setPassword("P@ssw0rd1!");
        req.setFirstName("Bob");
        req.setLastName("Jones");

        when(authService.register(any())).thenThrow(AuthException.emailAlreadyExists());

        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("EMAIL_EXISTS"));
    }

    @Test
    @DisplayName("POST /api/v1/auth/login should return 200 with tokens on success")
    void shouldReturn200WithTokensOnLogin() throws Exception {
        LoginRequest req = new LoginRequest();
        req.setEmail("alice@example.com");
        req.setPassword("P@ssw0rd1!");

        AuthResponse authResponse = AuthResponse.builder()
                .accessToken("access.token.jwt")
                .refreshToken("raw-refresh-token")
                .expiresIn(900L)
                .build();

        doNothing().when(rateLimitService).checkLoginRateLimit(anyString());
        when(authService.login(any(), anyString())).thenReturn(authResponse);

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").value("access.token.jwt"))
                .andExpect(jsonPath("$.token_type").value("Bearer"));
    }

    @Test
    @DisplayName("POST /api/v1/auth/login should return 401 on invalid credentials")
    void shouldReturn401OnInvalidCredentials() throws Exception {
        LoginRequest req = new LoginRequest();
        req.setEmail("alice@example.com");
        req.setPassword("WrongPassword!");

        doNothing().when(rateLimitService).checkLoginRateLimit(anyString());
        when(authService.login(any(), anyString())).thenThrow(AuthException.invalidCredentials());

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(req)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS"));
    }
}
