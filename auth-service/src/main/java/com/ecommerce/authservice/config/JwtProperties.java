package com.ecommerce.authservice.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Data
@Component
@ConfigurationProperties(prefix = "jwt")
public class JwtProperties {

    private String privateKey;
    private String publicKey;
    private int accessTokenTtlMinutes = 15;
    private int refreshTokenTtlDays = 7;
    private int resetTokenTtlHours = 1;
}
