package com.ecommerce.authservice.config;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class MetricsConfig {

    @Bean
    public Counter authLoginTotal(MeterRegistry registry) {
        return Counter.builder("auth_login_total")
                .description("Total number of login attempts")
                .register(registry);
    }

    @Bean
    public Counter authLoginFailuresTotal(MeterRegistry registry) {
        return Counter.builder("auth_login_failures_total")
                .description("Total number of failed login attempts")
                .register(registry);
    }

    @Bean
    public Counter userRegistrationTotal(MeterRegistry registry) {
        return Counter.builder("user_registration_total")
                .description("Total number of user registrations")
                .register(registry);
    }

    @Bean
    public Counter authTokenRefreshTotal(MeterRegistry registry) {
        return Counter.builder("auth_token_refresh_total")
                .description("Total number of token refresh operations")
                .register(registry);
    }
}
