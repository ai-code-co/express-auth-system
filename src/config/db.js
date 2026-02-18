const { Pool } = require("pg");
const logger = require("../utils/logger");
require("dotenv").config();

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

pool.on("connect", () => {
  // console.log("Connected to PostgreSQL");
  logger.info("PostgreSQL pool initialized");
});

pool.on("error", (err) => {
  // console.error("Unexpected error on idle client", err);
  logger.error({ err }, "Unexpected error on idle PostgreSQL client");
  process.exit(1);
});

module.exports = pool;
