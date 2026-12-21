# Secure Login System with Two-Factor Authentication (2FA)

A secure login web application built using Node.js and Express.js, featuring password hashing, input validation, session management, and TOTP-based Two-Factor Authentication using Google Authenticator.

## Features

- User registration and login
- Password hashing using bcrypt
- Password verification
- Input validation using express-validator
- SQL injection prevention using prepared statements
- Session management and secure logout
- Two-Factor Authentication (2FA) using Google Authenticator
- QR code generation for authenticator setup
- Six-digit time-based OTP verification
- Rate limiting to restrict repeated login attempts
- HTTP security headers using Helmet
- SQLite database for storing user information

## Technologies Used

- Node.js
- Express.js
- SQLite
- EJS
- bcrypt
- Speakeasy
- QRCode
- Express Session
- Helmet
- Express Validator
- Express Rate Limit

## How Two-Factor Authentication Works

1. User registers with their name, email, and password.
2. The password is hashed using bcrypt before being stored.
3. A unique TOTP secret is generated for the user.
4. A QR code is displayed for scanning through Google Authenticator.
5. The authenticator generates a six-digit OTP that changes periodically.
6. The server verifies the OTP before granting dashboard access.
7. On subsequent logins, both password and OTP verification are required.

## Project Structure

```text
secure-login-system/
│
├── public/
│   └── style.css
│
├── views/
│   ├── register.ejs
│   ├── login.ejs
│   ├── dashboard.ejs
│   ├── setup-2fa.ejs
│   └── verify-2fa.ejs
│
├── database.js
├── server.js
├── package.json
├── package-lock.json
└── .gitignore
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Vrish08/secure-login-system.git
```

### 2. Navigate to the project folder

```bash
cd secure-login-system
```

### 3. Install dependencies

```bash
npm install
```

### 4. Configure environment variables

Create a `.env` file in the root directory and add:

```env
SESSION_SECRET=your_long_random_secret
NODE_ENV=development
```

### 5. Start the application

```bash
node server.js
```

### 6. Open in your browser

```text
http://localhost:3000
```

Register an account, scan the QR code using Google Authenticator, and complete OTP verification.

## Security Measures

- Bcrypt password hashing with a cost factor of 12.
- Parameterized SQL queries.
- Server-side input validation.
- HTTP-only session cookies.
- Session regeneration after authentication.
- Authentication rate limiting.
- Helmet security headers.
- Environment variables for sensitive configuration.

## Future Improvements

- CSRF protection
- Encrypted storage of TOTP secrets
- Account recovery codes
- HTTPS deployment
- Additional authentication security controls
