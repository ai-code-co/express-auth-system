const express = require("express");
const router = express.Router();
const {
  signup,
  signin,
  logout,
  verifyEmail,
  testEmail,
  forgotPassword,
  resetPassword,
} = require("../controllers/authcontroller");
const { refresh } = require("../controllers/refreshcontroller");
const { protect } = require("../middlewares/authMiddleware");
const { loginLimiter } = require("../middlewares/rateLimiter");
const csrfProtection = require("../middlewares/csrf");

// POST /signup
router.post("/signup", signup);

router.post("/signin", loginLimiter, signin); // with rateLimiter middleware

router.post("/refresh", csrfProtection, refresh);

//test for protected route middleware
router.get("/me", protect, (req, res) => {
  res.json({
    message: "You are authenticated",
    user: req.user,
  });
});

// router.post("/logout", csrfProtection, logout);
router.post("/logout", logout);

router.get("/verify-email", verifyEmail);

router.post("/test-email", testEmail);

router.post("/forgot-password", forgotPassword);

router.post("/reset-password", resetPassword);

module.exports = router;
