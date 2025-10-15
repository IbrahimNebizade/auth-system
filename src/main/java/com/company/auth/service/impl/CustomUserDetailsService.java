package com.company.auth.service.impl;

import com.company.auth.entity.UserEntity;
import com.company.auth.repository.UserRepository;
import com.company.auth.security.CustomUserDetails;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import static com.company.auth.enums.UserStatus.DELETED;

@Service
@RequiredArgsConstructor
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    @Override
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        UserEntity user = userRepository.findByEmail(email)
                .orElseThrow(() -> new UsernameNotFoundException("User not found with email: " + email));
        if (user.getUserStatus() == DELETED) {
            throw new UsernameNotFoundException("User account is deleted: " + email);
        }
        return new CustomUserDetails(user);
    }
}
