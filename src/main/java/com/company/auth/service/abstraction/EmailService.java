package com.company.auth.service.abstraction;

public interface EmailService {
    void sendEmail(String to, String subject, String text);
}