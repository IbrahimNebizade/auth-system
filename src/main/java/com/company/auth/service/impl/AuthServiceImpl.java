package com.company.auth.service.impl;

import com.company.auth.dto.request.ChangePasswordRequest;
import com.company.auth.dto.request.LoginRequest;
import com.company.auth.dto.request.ResetPasswordRequest;
import com.company.auth.dto.request.UserRegisterRequest;
import com.company.auth.dto.request.VerifyOtpRequest;
import com.company.auth.dto.response.AuthResponse;
import com.company.auth.dto.response.UserResponse;
import com.company.auth.entity.UserEntity;
import com.company.auth.exception.custom.AlreadyExistException;
import com.company.auth.exception.custom.ConfirmPasswordException;
import com.company.auth.repository.UserRepository;
import com.company.auth.security.CustomUserDetails;
import com.company.auth.service.abstraction.AuthService;
import com.company.auth.service.abstraction.EmailService;
import com.company.auth.util.CacheUtilWithRedisson;
import com.company.auth.util.JWTUtil;
import io.jsonwebtoken.Claims;
import lombok.RequiredArgsConstructor;
import lombok.experimental.FieldDefaults;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static com.company.auth.exception.ExceptionConstants.ALREADY_EXCEPTION;
import static com.company.auth.exception.ExceptionConstants.CONFIRM_PASSWORD;
import static com.company.auth.mapper.UserMapper.USER_MAPPER;
import static java.util.concurrent.TimeUnit.MILLISECONDS;
import static java.util.concurrent.TimeUnit.MINUTES;
import static lombok.AccessLevel.PRIVATE;

@Service
@FieldDefaults(level = PRIVATE, makeFinal = true)
@RequiredArgsConstructor
@Slf4j
public class AuthServiceImpl implements AuthService {
    UserRepository userRepository;
    PasswordEncoder passwordEncoder;
    AuthenticationManager authenticationManager;
    JWTUtil jwtUtil;
    EmailService emailService;
    CacheUtilWithRedisson cache;
    private static final String USER_KEY_PREFIX = "pending:user:";
    private static final String OTP_KEY_PREFIX = "OTP:";

    private static final String REFRESH_KEY_PREFIX = "auth:refresh:";
    private static final String ACCESS_BLACKLIST_PREFIX = "auth:black:access:";

    @Override
    public String register(UserRegisterRequest request) {
        // 1️⃣ Email mövcuddursa, istisna at
        userRepository.findByEmail(request.getEmail())
                .ifPresent(user -> {
                    throw new AlreadyExistException(ALREADY_EXCEPTION.getCode(), ALREADY_EXCEPTION.getMessage());
                });

        // 2️⃣ Şifrələr eyni olmalıdır
        if (!request.getPassword().equals(request.getConfirmPassword())) {
            throw new ConfirmPasswordException(CONFIRM_PASSWORD.getCode(), CONFIRM_PASSWORD.getMessage());
        }

        // 3️⃣ OTP yarat
        String otp = String.valueOf(new Random().nextInt(900000) + 100000);

        // 4️⃣ Redis-də müvəqqəti user və OTP saxla
        cache.set(USER_KEY_PREFIX + request.getEmail(), request, 5, MINUTES);
        cache.set(OTP_KEY_PREFIX + request.getEmail(), otp, 5, MINUTES);
        emailService.sendEmail(request.getEmail(), "Your OTP Code", otp);
        return "OTP has been sent to your email";
    }

    @Override
    public UserResponse verifyOtp(VerifyOtpRequest request) {
        String email = request.getEmail();

        // 1️⃣ OTP-ni Redis-dən al
        String storedOtp = cache.get(OTP_KEY_PREFIX + email, String.class);
        if (storedOtp == null || !storedOtp.equals(request.getOtp())) {
            throw new RuntimeException("Invalid or expired OTP code");//InvalidOtpException
        }

        // 2️⃣ Pending user məlumatını al
        UserRegisterRequest pendingUser = cache.get(USER_KEY_PREFIX + email, UserRegisterRequest.class);
        if (pendingUser == null) {
            throw new IllegalStateException("No pending registration found or expired.");
        }

        // 3️⃣ DB-yə yaz (artıq təsdiqlənib)
        UserEntity user = USER_MAPPER.buildUserEntity(pendingUser);
        user.setPassword(passwordEncoder.encode(pendingUser.getPassword()));
        user.setConfirmPassword(passwordEncoder.encode(pendingUser.getPassword()));
        userRepository.save(user);

        // 4️⃣ Redis-dən sil
        cache.delete(OTP_KEY_PREFIX + email);
        cache.delete(USER_KEY_PREFIX + email);

        System.out.println("User verified and saved successfully: " + email);
        return USER_MAPPER.buildUserResponse(user);
    }

    // ---------- LOGIN ----------
    @Override
    public AuthResponse login(LoginRequest request) {
        // Spring Security vasitəsilə authenticate edirik
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getEmail(), request.getPassword())
        );

        // UserDetails-i əldə edirik (CustomUserDetails)
        CustomUserDetails userDetails = (CustomUserDetails) authentication.getPrincipal();

        // JWT üçün claims
        Map<String, Object> claims = Map.of(
                "userId", userDetails.getId(),
                "roles", userDetails.getAuthorities().stream()
                        .map(GrantedAuthority::getAuthority)
                        .collect(Collectors.toList())
        );

        String accessToken = jwtUtil.generateAccessToken(userDetails.getUsername(), claims);
        String refreshToken = jwtUtil.generateRefreshToken(userDetails.getUsername());

        // Refresh token-i Redis-də saxlayırıq
        cache.set(REFRESH_KEY_PREFIX + userDetails.getUsername(), refreshToken, 6, MINUTES);

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .user(USER_MAPPER.buildUserResponse(userDetails.user())) // userDetails içindəki UserEntity
                .build();
    }

    // ---------- CHANGE PASSWORD ----------
    @Override
    public void changePassword(Long id, ChangePasswordRequest request) {
        UserEntity user = userRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("User not found"));//NotFoundException

        if (!passwordEncoder.matches(request.getOldPassword(), user.getPassword())) {
            throw new RuntimeException("Old password is incorrect");//InvalidCredentialsException
        }

        if (!request.getNewPassword().equals(request.getConfirmPassword())) {
            throw new RuntimeException("New password and confirm password do not match");//ConfirmPasswordException
        }

        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        userRepository.save(user);

        // invalidate refresh token(s) for this user
        cache.delete(REFRESH_KEY_PREFIX + user.getEmail());
        // optionally blacklist current access token if you have it from context (not available here)
    }

    // ---------- LOGOUT ----------
    @Override
    public void logout(String authHeader) {
        // authHeader expected form: "Bearer <accessToken>"
        if (authHeader == null || !authHeader.startsWith("Bearer ")) return;

        String accessToken = authHeader.substring(7);
        String username = jwtUtil.extractUsername(accessToken);
        if (username != null) {
            // remove refresh token
            cache.delete(REFRESH_KEY_PREFIX + username);

            // blacklist access token until it expires
            long ttlMillis = computeTokenTtlMillis(accessToken);
            if (ttlMillis > 0) {
                // store any string value; TTL in seconds/minutes via set overload
                cache.set(ACCESS_BLACKLIST_PREFIX + accessToken, "blacklisted",
                        (int) MILLISECONDS.toMinutes(ttlMillis), MINUTES);
            }
        }
    }

    // ---------- FORGOT PASSWORD ----------
    @Override
    public void forgotPassword(String email) {
        userRepository.findByEmail(email)
                .orElseThrow(() -> new RuntimeException("User with given email not found"));

        // Generate 6-digit OTP
        String otp = String.format("%06d", new Random().nextInt(999999));

        // Store OTP in Redis with 10 min TTL
        cache.set(OTP_KEY_PREFIX + email, otp, 10, MINUTES);

    }

    // ---------- RESET PASSWORD ----------
    @Override
    public void resetPassword(ResetPasswordRequest request) {
        String cachedOtp = cache.get(OTP_KEY_PREFIX + request.getEmail(), String.class);
        if (cachedOtp == null || !cachedOtp.equals(request.getOtp())) {
            throw new RuntimeException("Invalid or expired OTP");
        }

        if (!request.getNewPassword().equals(request.getConfirmPassword())) {
            throw new RuntimeException("New password and confirm password do not match");
        }

        UserEntity user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("User not found"));

        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        userRepository.save(user);

        // Delete OTP after successful reset
        cache.delete(OTP_KEY_PREFIX + request.getEmail());
    }

    // ---------- helper ----------
    private long computeTokenTtlMillis(String token) {
        try {
            Claims claims = jwtUtil.extractAllClaims(token);
            if (claims == null || claims.getExpiration() == null) return -1;
            return claims.getExpiration().getTime() - System.currentTimeMillis();
        } catch (Exception e) {
            return -1;
        }
    }
}
