const jwt = require("jsonwebtoken");

exports.protect = (req, res, next) => {
  try {
    // Read access token from cookie
    const token = req.cookies?.accessToken;

    if (!token) {
      return res.status(401).json({ error: "Access token missing" });
    }

    // Verify token
    const decoded = jwt.verify(token, process.env.JWT_ACCESS_SECRET);

    // Attach user to request
    req.user = decoded;

    // Allow request to continue
    next();
  } catch (err) {
    return res.status(401).json({ error: "Invalid or expired access token" });
  }
};
