package com.company.auth.service.impl;

import com.company.auth.dto.request.UpdateUserRequest;
import com.company.auth.dto.response.UserResponse;
import com.company.auth.entity.UserEntity;
import com.company.auth.exception.custom.NotFoundException;
import com.company.auth.repository.UserRepository;
import com.company.auth.service.abstraction.UserService;
import lombok.RequiredArgsConstructor;
import lombok.experimental.FieldDefaults;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.stream.Collectors;

import static com.company.auth.enums.UserStatus.DELETED;
import static com.company.auth.exception.ExceptionConstants.USER_NOT_FOUND;
import static com.company.auth.mapper.UserMapper.USER_MAPPER;
import static lombok.AccessLevel.PRIVATE;

@Service
@FieldDefaults(level = PRIVATE, makeFinal = true)
@RequiredArgsConstructor
public class UserServiceImpl implements UserService {
    UserRepository userRepository;

    @Override
    public List<UserResponse> getAllUsers() {
        return userRepository.findAll()
                .stream()
                .map(USER_MAPPER::buildUserResponse)
                .collect(Collectors.toList());
    }

    @Override
    public UserResponse getUserById(Long id) {
        UserEntity userEntity = fetchUserIfExist(id);

        return USER_MAPPER.buildUserResponse(userEntity);
    }

    @Override
    public UserResponse updateUser(Long id, UpdateUserRequest request) {
        UserEntity userEntity = fetchUserIfExist(id);
        USER_MAPPER.updateUser(userEntity, request);
        userRepository.save(userEntity);

        return USER_MAPPER.buildUserResponse(userEntity);
    }

    @Override
    public void deleteUser(Long id) {
        UserEntity userEntity = fetchUserIfExist(id);
        userEntity.setUserStatus(DELETED);

        userRepository.save(userEntity);
    }

    private UserEntity fetchUserIfExist(Long id) {
        return userRepository.findById(id).orElseThrow
                (() -> new NotFoundException(USER_NOT_FOUND.getCode(), USER_NOT_FOUND.getMessage()));
    }
}