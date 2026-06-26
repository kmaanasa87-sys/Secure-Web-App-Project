# Secure Web Application Implementation

This project implements a secure Sign-Up and Login interface engineered with a strong emphasis on modern application security best practices.

### Key Security Controls Implemented:
1. **SQL Injection Mitigation**: Parameterized queries prevent SQL injection.
2. **XSS Protection**: Jinja2 template auto-escaping.
3. **Robust Input Validation**: Flask-WTF form validation.
4. **Password Cryptography**: PBKDF2 password hashing.
5. **Secure Session Management**: HTTPOnly cookies with timeout.