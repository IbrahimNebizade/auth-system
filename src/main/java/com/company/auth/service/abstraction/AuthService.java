package com.company.auth.service.abstraction;


import com.company.auth.dto.request.ChangePasswordRequest;
import com.company.auth.dto.request.LoginRequest;
import com.company.auth.dto.request.ResetPasswordRequest;
import com.company.auth.dto.request.UserRegisterRequest;
import com.company.auth.dto.request.VerifyOtpRequest;
import com.company.auth.dto.response.AuthResponse;
import com.company.auth.dto.response.UserResponse;

public interface AuthService {
    String register(UserRegisterRequest request);

    AuthResponse login(LoginRequest request);
    UserResponse verifyOtp(VerifyOtpRequest request);
    void changePassword(Long id, ChangePasswordRequest request);

    void logout(String authHeader);

    void forgotPassword(String email);

    void resetPassword(ResetPasswordRequest request);
}