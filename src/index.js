const express = require("express");
require("dotenv").config();
const pool = require("./config/db");
const authRoutes = require("./routes/auth");
const cookieParser = require("cookie-parser");
const app = express();
const path = require("path");
const helmet = require("helmet");
const csrfProtection = require("./middlewares/csrf");
const logger = require("./utils/logger");
app.use(express.static(path.join(__dirname, "../public")));

app.use(helmet()); // automatically adds all browser level security headers correctly. (done before https and csrf)

// Middleware to parse JSON
app.use(express.json());

// Middleware to parse cookies
app.use(cookieParser());

// csrf protection
app.get("/api/csrf-token", csrfProtection, (req, res) => {
  res.json({ csrfToken: req.csrfToken() });
});

// Routes
app.use("/api/auth", authRoutes);

// Health check route
app.get("/health", async (req, res) => {
  try {
    const result = await pool.query("SELECT NOW()");
    res.status(200).json({
      status: "OK",
      dbTime: result.rows[0].now,
    });
  } catch (err) {
    res.status(500).json({
      status: "DB connection failed",
      error: err.message,
    });
  }
});

const PORT = process.env.PORT || 5000;

// global error handler for csrf token missing error
app.use((err, req, res, next) => {
  if (err.code === "EBADCSRFTOKEN") {
    return res.status(403).json({
      error: "Invalid or missing CSRF token",
    });
  }

  next(err);
});

// db connection logger
(async () => {
  try {
    await pool.query("SELECT 1");
    logger.info("Database connected successfully");
  } catch (err) {
    logger.error({ err }, "Database connection failed");
    process.exit(1);
  }
})();

app.listen(PORT, () => {
  // console.log(`Server running on port ${PORT}`);
  logger.info({ port: PORT }, "Server started successfully");
});
