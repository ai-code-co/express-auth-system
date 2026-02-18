const bcrypt = require("bcrypt");
const pool = require("../config/db");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const mg = require("../utils/mailgun");
const logger = require("../utils/logger");

// sign up

exports.signup = async (req, res) => {
  const ipAddress = req.headers["x-forwarded-for"] || req.socket.remoteAddress;

  try {
    const { email, password } = req.body;

    logger.info({ email, ip: ipAddress }, "Signup attempt started");

    if (!email || !password) {
      logger.warn({ email, ip: ipAddress }, "Signup failed - invalid input");
      return res.status(400).json({ error: "Invalid input" });
    }

    // Check if user exists
    const userExists = await pool.query(
      "SELECT id FROM users WHERE email = $1",
      [email],
    );

    if (userExists.rows.length > 0) {
      logger.warn(
        { email, ip: ipAddress },
        "Signup failed - email already exists",
      );
      return res.status(400).json({ error: "Invalid credentials" });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 12);

    // Create user as UNVERIFIED
    const newUser = await pool.query(
      `INSERT INTO users (email, password_hash, status, email_verified)
       VALUES ($1, $2, $3, $4)
       RETURNING id, email`,
      [email, hashedPassword, "unverified", false],
    );

    const userId = newUser.rows[0].id;

    // Generate verification token
    const verificationToken = crypto.randomBytes(32).toString("hex");

    // Hash token before storing
    const tokenHash = crypto
      .createHash("sha256")
      .update(verificationToken)
      .digest("hex");

    // Token expiry (24 hours)
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);

    // Store hashed token
    await pool.query(
      `INSERT INTO email_verifications (user_id, token_hash, expires_at)
       VALUES ($1, $2, $3)`,
      [userId, tokenHash, expiresAt],
    );

    // sending verification main from mailgun
    const verificationLink = `http://localhost:5000/api/auth/verify-email?token=${verificationToken}`;

    await mg.messages.create(process.env.MAILGUN_DOMAIN, {
      from: `${process.env.MAILGUN_FROM}`,
      to: email,
      subject: "Verify Your Email",
      text: `Welcome! Please verify your account by clicking the link below:\n\n${verificationLink}\n\nThis link expires in 24 hours.`,
    });

    logger.info({ userId, email }, "Verification email sent");

    logger.info(
      { userId, email, ip: ipAddress },
      "Signup successful - user created",
    );
    res.status(201).json({
      message: "Account created. Please verify your email.",
    });
  } catch (err) {
    logger.error(
      {
        message: err.message,
        stack: err.stack,
      },
      "Signup controller error",
    );
    res.status(500).json({ error: "Server error" });
  }
};

// sign in
exports.signin = async (req, res) => {
  try {
    const { email, password } = req.body;

    logger.info({ email, ip: req.ip }, "Signin attempt started");

    if (!email || !password) {
      return res.status(400).json({ error: "Email and password are required" });
    }

    // Find user
    const userResult = await pool.query(
      "SELECT * FROM users WHERE email = $1",
      [email],
    );

    if (userResult.rows.length === 0) {
      logger.warn({ email, ip: req.ip }, "Signin failed - user not found");
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const user = userResult.rows[0];

    // Check if account is locked
    if (user.locked_until && new Date(user.locked_until) > new Date()) {
      logger.warn(
        { userId: user.id, ip: req.ip },
        "Signin blocked - account locked",
      );
      return res.status(403).json({
        error: "Account is locked. Try again later.",
      });
    }

    // Compare password
    const validPassword = await bcrypt.compare(password, user.password_hash);
    if (!validPassword) {
      logger.warn(
        { userId: user.id, ip: req.ip },
        "Signin failed - invalid password",
      );
      const newAttempts = user.failed_login_attempts + 1;

      if (newAttempts >= 5) {
        logger.error(
          { userId: user.id, ip: req.ip, attempts: newAttempts },
          "Account locked due to too many failed attempts",
        );

        await pool.query(
          `UPDATE users
       SET failed_login_attempts = $1,
           locked_until = NOW() + INTERVAL '15 minutes'
       WHERE id = $2`,
          [newAttempts, user.id],
        );

        return res.status(403).json({
          error:
            "Account locked due to too many failed attempts. Try again later.",
        });
      }

      await pool.query(
        `UPDATE users
     SET failed_login_attempts = $1
     WHERE id = $2`,
        [newAttempts, user.id],
      );

      return res.status(401).json({ error: "Invalid credentials" });
    }

    // Block unverified or inactive users
    if (user.status !== "active" || !user.email_verified) {
      logger.warn(
        { userId: user.id, ip: req.ip },
        "Signin blocked - inactive or unverified account",
      );
      return res.status(401).json({ error: "Invalid credentials" });
    }

    // resetting failed attempts and unlock account on successful login
    await pool.query(
      `UPDATE users
   SET failed_login_attempts = 0,
       locked_until = NULL
   WHERE id = $1`,
      [user.id],
    );

    // device tracking after successfull login
    // IP address
    const ipAddress =
      req.headers["x-forwarded-for"] || req.socket.remoteAddress;

    // device info
    const userAgent = req.headers["user-agent"];

    // Check if this IP was used before
    const previousLogin = await pool.query(
      `SELECT 1 FROM login_activity
   WHERE user_id = $1 AND ip_address = $2
   LIMIT 1`,
      [user.id, ipAddress],
    );

    const isNewDevice = previousLogin.rows.length === 0;

    if (isNewDevice) {
      logger.info({ userId: user.id, ip: ipAddress }, "New device detected");
    }

    // storing login activity to db table
    await pool.query(
      `INSERT INTO login_activity (user_id, ip_address, user_agent)
   VALUES ($1, $2, $3)`,
      [user.id, ipAddress, userAgent],
    );

    // Generate tokens
    const accessToken = jwt.sign(
      { user_id: user.id, email: user.email },
      process.env.JWT_ACCESS_SECRET,
      { expiresIn: "15m" },
    );

    const refreshToken = jwt.sign(
      { user_id: user.id },
      process.env.JWT_REFRESH_SECRET,
      { expiresIn: "7d" },
    );

    // Hash refresh token before storing
    const hashedRefreshToken = await bcrypt.hash(refreshToken, 10);

    await pool.query(
      `INSERT INTO auth_sessions (user_id, refresh_token_hash, expires_at)
       VALUES ($1, $2, NOW() + INTERVAL '7 days')`,
      [user.id, hashedRefreshToken],
    );

    // res.cookie("accessToken", accessToken, {
    //   httpOnly: true,
    //   secure: true,
    //   sameSite: "strict",
    //   maxAge: 15 * 60 * 1000, // 15 minutes
    // });

    res.cookie("accessToken", accessToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
      maxAge: 15 * 60 * 1000, // 15 minutes
    });

    res.cookie("refreshToken", refreshToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
      maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
    });

    logger.info({ userId: user.id, ip: ipAddress }, "Signin successful");
    res.json({ message: "Signin successful" });
  } catch (err) {
    logger.error({ err }, "Signin controller error");
    res.status(500).json({ error: "Server error" });
  }
};

// logout
exports.logout = async (req, res) => {
  try {
    const refreshToken = req.cookies?.refreshToken;

    if (!refreshToken) {
      return res.status(400).json({ error: "No refresh token provided" });
    }

    // Get all sessions for safety (simple version first)
    const sessions = await pool.query(
      "SELECT id, refresh_token_hash FROM auth_sessions",
    );

    let sessionToDelete = null;

    for (const session of sessions.rows) {
      const match = await bcrypt.compare(
        refreshToken,
        session.refresh_token_hash,
      );

      if (match) {
        sessionToDelete = session.id;
        break;
      }
    }

    if (sessionToDelete) {
      await pool.query("DELETE FROM auth_sessions WHERE id = $1", [
        sessionToDelete,
      ]);
    }

    // Clear cookies
    res.clearCookie("accessToken");
    res.clearCookie("refreshToken");

    res.json({ message: "Logged out successfully" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
};

// email verification (this api gets called when user clicks the link sent to them via email)
exports.verifyEmail = async (req, res) => {
  try {
    const { token } = req.query;

    if (!token) {
      return res.status(400).json({ error: "Invalid token" });
    }

    // Hash incoming token
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");

    // Find token in DB
    const verificationRecord = await pool.query(
      `SELECT * FROM email_verifications WHERE token_hash = $1`,
      [tokenHash],
    );

    if (verificationRecord.rows.length === 0) {
      return res.status(400).json({ error: "Invalid or expired token" });
    }

    const record = verificationRecord.rows[0];

    // Check expiration
    if (new Date(record.expires_at) < new Date()) {
      return res.status(400).json({ error: "Token expired" });
    }

    // Activate user
    await pool.query(
      `UPDATE users
       SET status = 'active',
           email_verified = true,
           updated_at = NOW()
       WHERE id = $1`,
      [record.user_id],
    );

    // Delete verification record
    await pool.query(`DELETE FROM email_verifications WHERE id = $1`, [
      record.id,
    ]);

    res.status(200).json({ message: "Email verified successfully" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
};

// test email
exports.testEmail = async (req, res) => {
  try {
    const mg = require("../utils/mailgun");

    const data = await mg.messages.create(process.env.MAILGUN_DOMAIN, {
      from: `Auth App <postmaster@${process.env.MAILGUN_DOMAIN}>`,
      to: "tusharrajput2002@gmail.com",
      subject: "Mailgun Test",
      text: "If you received this, Mailgun is working 🚀",
    });

    res.json({ message: "Email sent", data });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Email failed" });
  }
};

// forgot password
exports.forgotPassword = async (req, res) => {
  const ipAddress = req.headers["x-forwarded-for"] || req.socket.remoteAddress;

  try {
    const { email } = req.body;

    logger.info({ email, ip: ipAddress }, "Password reset requested");

    if (!email) {
      logger.warn({ ip: ipAddress }, "Password reset failed - email missing");
      return res.status(400).json({ error: "Email is required" });
    }

    // Find user
    const userResult = await pool.query(
      "SELECT id, email FROM users WHERE email = $1",
      [email],
    );

    // if user email does not exist
    if (userResult.rows.length === 0) {
      logger.warn(
        { email, ip: ipAddress },
        "Password reset requested for non-existent email",
      );
      return res.json({
        message: "If the email exists, a reset link has been sent.",
      });
    }

    const user = userResult.rows[0];

    // Generate reset token
    const resetToken = crypto.randomBytes(32).toString("hex");

    // Hash token before storing
    const tokenHash = crypto
      .createHash("sha256")
      .update(resetToken)
      .digest("hex");

    // Expiry (30 minutes)
    const expiresAt = new Date(Date.now() + 30 * 60 * 1000);

    // Store hashed token
    await pool.query(
      `INSERT INTO password_resets (user_id, token_hash, expires_at)
       VALUES ($1, $2, $3)`,
      [user.id, tokenHash, expiresAt],
    );

    logger.info(
      { userId: user.id, ip: ipAddress },
      "Password reset token generated",
    );

    // Create reset link
    // const resetLink = `http://localhost:5000/api/auth/reset-password?token=${resetToken}`;
    const resetLink = `http://localhost:5000/reset-password.html?token=${resetToken}`;

    // Send email via Mailgun
    await mg.messages.create(process.env.MAILGUN_DOMAIN, {
      from: process.env.MAILGUN_FROM,
      to: user.email,
      subject: "Password Reset Request",
      text: `You requested a password reset.\n\nClick the link below to reset your password:\n\n${resetLink}\n\nThis link expires in 30 minutes.\n\nIf you did not request this, ignore this email.`,
    });

    logger.info({ userId: user.id }, "Password reset email sent");

    res.json({
      message: "If the email exists, a reset link has been sent.",
    });
  } catch (err) {
    logger.error(
      {
        message: err.message,
        stack: err.stack,
      },
      "Forgot password controller error",
    );
    res.status(500).json({ error: "Server error" });
  }
};

// reset password
exports.resetPassword = async (req, res) => {
  const ipAddress = req.headers["x-forwarded-for"] || req.socket.remoteAddress;

  try {
    const { token, newPassword } = req.body;

    logger.info({ ip: ipAddress }, "Password reset attempt started");

    if (!token || !newPassword) {
      logger.warn({ ip: ipAddress }, "Password reset failed - invalid input");
      return res.status(400).json({ error: "Invalid input" });
    }

    // Hash incoming token
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");

    // Find token in DB
    const resetResult = await pool.query(
      "SELECT * FROM password_resets WHERE token_hash = $1",
      [tokenHash],
    );

    if (resetResult.rows.length === 0) {
      return res.status(400).json({ error: "Invalid or expired token" });
    }

    const resetRecord = resetResult.rows[0];

    // Check expiry
    if (new Date(resetRecord.expires_at) < new Date()) {
      await pool.query("DELETE FROM password_resets WHERE id = $1", [
        resetRecord.id,
      ]);
      logger.warn(
        { userId: resetRecord.user_id, ip: ipAddress },
        "Password reset failed - token expired",
      );
      return res.status(400).json({ error: "Token expired" });
    }

    // Hash new password
    const hashedPassword = await bcrypt.hash(newPassword, 12);

    // Update user password
    await pool.query(
      `UPDATE users
       SET password_hash = $1,
           updated_at = NOW()
       WHERE id = $2`,
      [hashedPassword, resetRecord.user_id],
    );

    // Delete reset token
    await pool.query("DELETE FROM password_resets WHERE id = $1", [
      resetRecord.id,
    ]);

    // delete all sessions of this particular user
    await pool.query("DELETE FROM auth_sessions WHERE user_id = $1", [
      resetRecord.user_id,
    ]);

    logger.info(
      { userId: resetRecord.user_id, ip: ipAddress },
      "Password successfully reset",
    );
    res.json({ message: "Password reset successful. Please login again." });
  } catch (err) {
    logger.error(
      {
        message: err.message,
        stack: err.stack,
      },
      "Reset password controller error",
    );

    res.status(500).json({ error: "Server error" });
  }
};
