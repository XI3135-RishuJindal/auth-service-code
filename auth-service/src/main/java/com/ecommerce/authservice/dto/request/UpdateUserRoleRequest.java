package com.ecommerce.authservice.dto.request;

import com.ecommerce.authservice.domain.model.UserRole;
import jakarta.validation.constraints.NotNull;
import lombok.Data;

@Data
public class UpdateUserRoleRequest {

    @NotNull(message = "Role is required")
    private UserRole role;
}
