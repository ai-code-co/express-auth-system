const pool = require("../config/db");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

exports.refresh = async (req, res) => {
  try {
    // Get refresh token from cookie
    const refreshToken = req.cookies.refreshToken;
    if (!refreshToken) {
      return res.status(400).json({ error: "Refresh token missing" });
    }

    // Get all active sessions from DB
    const sessionsResult = await pool.query("SELECT * FROM auth_sessions");
    const sessions = sessionsResult.rows;

    let session = null;

    // Compare cookie token with hashed tokens in DB
    for (let s of sessions) {
      const match = await bcrypt.compare(refreshToken, s.refresh_token_hash);
      if (match) {
        session = s;
        break;
      }
    }

    // Invalid token
    if (!session) {
      return res.status(401).json({ error: "Invalid refresh token" });
    }

    // Check expiration
    if (new Date(session.expires_at) < new Date()) {
      // Delete expired token from DB
      await pool.query("DELETE FROM auth_sessions WHERE id = $1", [session.id]);
      return res
        .status(401)
        .json({ error: "Refresh token expired, please login again" });
    }

    // Get user info
    const userResult = await pool.query("SELECT * FROM users WHERE id = $1", [
      session.user_id,
    ]);
    const user = userResult.rows[0];

    // Issue new access token
    const newAccessToken = jwt.sign(
      { user_id: user.id, email: user.email },
      process.env.JWT_ACCESS_SECRET,
      { expiresIn: "15m" },
    );

    // Optionally, rotate refresh token
    const newRefreshToken = jwt.sign(
      { user_id: user.id },
      process.env.JWT_REFRESH_SECRET,
      { expiresIn: "7d" },
    );

    const hashedNewRefreshToken = await bcrypt.hash(newRefreshToken, 10);

    // Store new refresh token & delete old
    await pool.query(
      "UPDATE auth_sessions SET refresh_token_hash = $1, expires_at = NOW() + INTERVAL '7 days' WHERE id = $2",
      [hashedNewRefreshToken, session.id],
    );

    // Send new tokens as cookies
    res.cookie("accessToken", newAccessToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
      maxAge: 15 * 60 * 1000, // 15 minutes
    });

    res.cookie("refreshToken", newRefreshToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
      maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
    });

    res.json({ message: "Tokens refreshed successfully" });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
};
