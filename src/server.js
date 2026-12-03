
const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

dotenv.config();

const app = express();
app.use(cors({
  origin: process.env.ALLOWED_ORIGINS
    ? process.env.ALLOWED_ORIGINS.split(",")
    : true
}));
app.use(express.json({ limit: "5mb" }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL
    ? { rejectUnauthorized: false }
    : false
});

const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET;

app.get("/", (req, res) => {
  res.send("Serveur Galerie CIA opérationnel");
});

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "ok", database: "connected" });
  } catch (error) {
    res.status(500).json({
      status: "error",
      message: "Database unavailable"
    });
  }
});

function authenticate(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : null;

  if (!token || !SECRET) {
    return res.status(401).json({ error: "Accès refusé" });
  }

  try {
    req.user = jwt.verify(token, SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Session invalide" });
  }
}

app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const result = await pool.query(
      "SELECT id, email, password_hash, role FROM admins WHERE email = $1",
      [email]
    );

    if (!result.rows.length ||
        !(await bcrypt.compare(password, result.rows[0].password_hash))) {
      return res.status(401).json({ error: "Identifiants incorrects" });
    }

    const admin = result.rows[0];
    const token = jwt.sign(
      { id: admin.id, email: admin.email, role: admin.role },
      SECRET,
      { expiresIn: "8h" }
    );

    res.json({
      token,
      admin: { id: admin.id, email: admin.email, role: admin.role }
    });
  } catch {
    res.status(500).json({ error: "Erreur de connexion" });
  }
});

const collections = [
  "artists", "artworks", "exhibitions", "news",
  "contacts", "orders", "messages"
];

app.get("/api/:collection", async (req, res) => {
  const name = req.params.collection;
  if (!collections.includes(name) || ["messages", "orders"].includes(name)) {
    return res.status(404).json({ error: "Introuvable" });
  }

  try {
    const result = await pool.query(
      `SELECT * FROM ${name} ORDER BY id DESC`
    );
    res.json(result.rows);
  } catch {
    res.status(500).json({ error: "Erreur serveur" });
  }
});

app.get("/api/admin/:collection", authenticate, async (req, res) => {
  const name = req.params.collection;
  if (!collections.includes(name)) {
    return res.status(404).json({ error: "Introuvable" });
  }

  try {
    const result = await pool.query(
      `SELECT * FROM ${name} ORDER BY id DESC`
    );
    res.json(result.rows);
  } catch {
    res.status(500).json({ error: "Erreur serveur" });
  }
});

app.post("/api/:collection", async (req, res) => {
  const name = req.params.collection;
  if (!["messages", "orders"].includes(name)) {
    return res.status(404).json({ error: "Introuvable" });
  }

  try {
    const result = await pool.query(
      `INSERT INTO ${name} (data) VALUES ($1) RETURNING id`,
      [JSON.stringify(req.body)]
    );
    res.status(201).json({ id: result.rows[0].id });
  } catch {
    res.status(500).json({ error: "Erreur serveur" });
  }
});

app.post("/api/admin/:collection", authenticate, async (req, res) => {
  const name = req.params.collection;
  if (!collections.includes(name)) {
    return res.status(404).json({ error: "Introuvable" });
  }

  try {
    const result = await pool.query(
      `INSERT INTO ${name} (data) VALUES ($1) RETURNING *`,
      [JSON.stringify(req.body)]
    );
    res.status(201).json(result.rows[0]);
  } catch {
    res.status(500).json({ error: "Erreur serveur" });
  }
});

app.listen(PORT, () => {
  console.log(`Galerie CIA server running on port ${PORT}`);
});
