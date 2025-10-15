package com.company.auth.service.abstraction;

import com.company.auth.dto.request.UpdateUserRequest;
import com.company.auth.dto.response.UserResponse;

import java.util.List;

public interface UserService {
    List<UserResponse> getAllUsers();

    UserResponse getUserById(Long id);

    UserResponse updateUser(Long id, UpdateUserRequest request);

    void deleteUser(Long id);
}