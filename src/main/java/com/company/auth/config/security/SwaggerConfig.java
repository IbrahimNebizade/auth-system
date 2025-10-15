package com.company.auth.config.security;


import io.swagger.v3.oas.annotations.OpenAPIDefinition;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.info.Info;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.security.SecurityScheme;
import org.springframework.context.annotation.Configuration;

@Configuration
@OpenAPIDefinition(
        info = @Info(title = "Auth API", version = "v1"),
        security = @SecurityRequirement(name = "bearerAuth") // default security requirement
)
@SecurityScheme(
        name = "bearerAuth",          // Swagger-də tanınan ad
        type = SecuritySchemeType.HTTP,
        scheme = "bearer",            // Bearer auth tipi
        bearerFormat = "JWT"          // JWT formatında olduğunu göstərir
)
public class SwaggerConfig {
}
