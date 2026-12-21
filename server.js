
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const bcrypt = require("bcrypt");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { body, validationResult } = require("express-validator");
const speakeasy = require("speakeasy");
const QRCode = require("qrcode");
const db = require("./database");

const app = express();

app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: false }));
app.use(express.static("public"));
app.use(helmet());

app.use(session({
    store: new SQLiteStore({
        db: "sessions.sqlite",
        dir: "./"
    }),
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "strict",
        maxAge: 1000 * 60 * 30
    }
}));

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    message: "Too many attempts. Please try again later."
});

const findUser = db.prepare(
    "SELECT * FROM users WHERE email = ?"
);

const getUserById = db.prepare(
    "SELECT * FROM users WHERE id = ?"
);

const insertUser = db.prepare(
    "INSERT INTO users (name, email, password) VALUES (?, ?, ?)"
);

// Check whether user is fully logged in
function requireLogin(req, res, next) {
    if (!req.session.userId) {
        return res.redirect("/login");
    }
    next();
}

// Check whether password verification has happened
function requirePendingLogin(req, res, next) {
    if (!req.session.pendingUserId) {
        return res.redirect("/login");
    }
    next();
}

// Home
app.get("/", (req, res) => {
    res.redirect("/login");
});

// Registration page
app.get("/register", (req, res) => {
    res.render("register", { error: null });
});

// Register user
app.post("/register", authLimiter,
    [
        body("name").trim().isLength({ min: 2, max: 50 }),
        body("email").trim().isEmail().normalizeEmail(),
        body("password").isLength({ min: 8, max: 72 })
    ],
    async (req, res) => {
        const errors = validationResult(req);

        if (!errors.isEmpty()) {
            return res.render("register", {
                error: "Enter a valid name, email and password (at least 8 characters)."
            });
        }

        const { name, password } = req.body;
        const email = req.body.email.trim().toLowerCase();

        try {
            const hashedPassword = await bcrypt.hash(password, 12);

            const result = insertUser.run(
                name,
                email,
                hashedPassword
            );

            const userId = Number(result.lastInsertRowid);

            req.session.regenerate(err => {
                if (err) {
                    return res.status(500).send("Session error");
                }

                req.session.pendingUserId = userId;

                req.session.save(err => {
                    if (err) {
                        return res.status(500).send("Session error");
                    }

                    res.redirect("/setup-2fa");
                });
            });

        } catch (error) {
            if (error.code === "SQLITE_CONSTRAINT_UNIQUE") {
                return res.render("register", {
                    error: "Email is already registered."
                });
            }

            console.error(error);
            res.status(500).send("Something went wrong.");
        }
    }
);

// Login page
app.get("/login", (req, res) => {
    res.render("login", { error: null });
});

// Login user
app.post("/login", authLimiter,
    [
        body("email").trim().isEmail().normalizeEmail(),
        body("password").notEmpty().isLength({ max: 72 })
    ],
    async (req, res) => {
        const errors = validationResult(req);

        if (!errors.isEmpty()) {
            return res.render("login", {
                error: "Please enter valid login details."
            });
        }

        const email = req.body.email.trim().toLowerCase();
        const password = req.body.password;

        try {
            const user = findUser.get(email);

            if (!user || !(await bcrypt.compare(password, user.password))) {
                return res.status(401).render("login", {
                    error: "Invalid email or password."
                });
            }

            req.session.regenerate(err => {
                if (err) {
                    return res.status(500).send("Session error");
                }

                req.session.pendingUserId = user.id;

                req.session.save(err => {
                    if (err) {
                        return res.status(500).send("Session error");
                    }

                    if (user.totp_enabled) {
                        return res.redirect("/verify-2fa");
                    }

                    res.redirect("/setup-2fa");
                });
            });

        } catch (error) {
            console.error(error);
            res.status(500).send("Something went wrong.");
        }
    }
);

// First-time 2FA setup
app.get("/setup-2fa", requirePendingLogin, async (req, res) => {
    try {
        const user = getUserById.get(req.session.pendingUserId);

        if (!user) {
            return res.redirect("/login");
        }

        if (user.totp_enabled) {
            return res.redirect("/verify-2fa");
        }

        if (!user.totp_secret) {
            const secret = speakeasy.generateSecret({
                name: `Secure Login (${user.email})`
            });

            db.prepare(
                "UPDATE users SET totp_secret = ? WHERE id = ?"
            ).run(secret.base32, user.id);
        }

        const updatedUser = getUserById.get(user.id);

        const otpUrl = speakeasy.otpauthURL({
            secret: updatedUser.totp_secret,
            label: user.email,
            issuer: "Secure Login",
            encoding: "base32"
        });

        const qrCode = await QRCode.toDataURL(otpUrl);

        res.render("setup-2fa", {
            qrCode,
            error: null
        });

    } catch (error) {
        console.error(error);
        res.status(500).send("Could not generate 2FA setup.");
    }
});

// Verify first-time 2FA setup
app.post("/setup-2fa", requirePendingLogin, authLimiter, async (req, res) => {
    try {
        const user = getUserById.get(req.session.pendingUserId);

        if (!user || user.totp_enabled || !user.totp_secret) {
            return res.redirect("/login");
        }

        const token = req.body.token;

        const valid = /^\d{6}$/.test(token || "") &&
            speakeasy.totp.verify({
                secret: user.totp_secret,
                encoding: "base32",
                token,
                window: 1
            });

        if (!valid) {
            const otpUrl = speakeasy.otpauthURL({
                secret: user.totp_secret,
                label: user.email,
                issuer: "Secure Login",
                encoding: "base32"
            });

            const qrCode = await QRCode.toDataURL(otpUrl);

            return res.status(400).render("setup-2fa", {
                qrCode,
                error: "Invalid code. Please try again."
            });
        }

        db.prepare(
            "UPDATE users SET totp_enabled = 1 WHERE id = ?"
        ).run(user.id);

        req.session.regenerate(err => {
            if (err) {
                return res.status(500).send("Session error");
            }

            req.session.userId = user.id;
            req.session.userName = user.name;

            req.session.save(err => {
                if (err) {
                    return res.status(500).send("Session error");
                }

                res.redirect("/dashboard");
            });
        });

    } catch (error) {
        console.error(error);
        res.status(500).send("Something went wrong.");
    }
});

// 2FA verification for returning users
app.get("/verify-2fa", requirePendingLogin, (req, res) => {
    res.render("verify-2fa", {
        error: null
    });
});

app.post("/verify-2fa", requirePendingLogin, authLimiter, (req, res) => {
    const user = getUserById.get(req.session.pendingUserId);
    const token = req.body.token;

    const valid = user &&
        user.totp_enabled &&
        /^\d{6}$/.test(token || "") &&
        speakeasy.totp.verify({
            secret: user.totp_secret,
            encoding: "base32",
            token,
            window: 1
        });

    if (!valid) {
        return res.status(401).render("verify-2fa", {
            error: "Invalid authentication code."
        });
    }

    req.session.regenerate(err => {
        if (err) {
            return res.status(500).send("Session error");
        }

        req.session.userId = user.id;
        req.session.userName = user.name;

        req.session.save(err => {
            if (err) {
                return res.status(500).send("Session error");
            }

            res.redirect("/dashboard");
        });
    });
});

// Protected dashboard
app.get("/dashboard", requireLogin, (req, res) => {
    res.render("dashboard", {
        name: req.session.userName
    });
});

// Logout
app.post("/logout", requireLogin, (req, res) => {
    req.session.destroy(err => {
        if (err) {
            return res.status(500).send("Logout failed");
        }

        res.clearCookie("connect.sid");
        res.redirect("/login");
    });
});

// Start server
const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});
