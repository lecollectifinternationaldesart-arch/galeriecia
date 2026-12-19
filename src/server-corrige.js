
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

const collections = [
  "artists",
  "artworks",
  "exhibitions",
  "news",
  "contacts",
  "orders",
  "messages"
];

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id BIGSERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'admin',
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  for (const name of collections) {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS ${name} (
        id BIGSERIAL PRIMARY KEY,
        data JSONB NOT NULL DEFAULT '{}'::jsonb,
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);
  }

  console.log("Base de données Galerie CIA initialisée.");
}
app.get("/admin-setup", (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html lang="fr">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>Administration Galerie CIA</title>
    </head>
    <body>
      <h2>Créer le premier administrateur</h2>
      <form id="setupForm">
        <p><input type="email" id="email" value="lecollectifinternationaldesart@gmail.com" required></p>
        <p><input type="password" id="password" placeholder="Mot de passe (12 caractères minimum)" minlength="12" required></p>
        <p><input type="password" id="setupKey" placeholder="Clé de configuration" required></p>
        <button type="submit">Créer le compte</button>
      </form>
      <p id="result"></p>
      <script>
        document.getElementById("setupForm").addEventListener("submit", async (e) => {
          e.preventDefault();
          const result = document.getElementById("result");
          result.textContent = "Création en cours...";
          try {
            const response = await fetch("/api/auth/setup", {
              method: "POST",
              headers: {"Content-Type": "application/json"},
              body: JSON.stringify({
                email: document.getElementById("email").value,
                password: document.getElementById("password").value,
                setupKey: document.getElementById("setupKey").value
              })
            });
            const data = await response.json();
            result.textContent = data.message || data.error || "Réponse reçue";
            if (response.ok) e.target.reset();
          } catch {
            result.textContent = "Erreur de connexion au serveur.";
          }
        });
      </script>
    </body>
    </html>
  `);
});
app.get("/", (req, res) => {
  res.send("Serveur Galerie CIA opérationnel");
});

app.get("/api/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({
      status: "ok",
      database: "connected"
    });
  } catch (error) {
    console.error("Erreur santé base de données:", error.message);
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
  } catch (error) {
    return res.status(401).json({ error: "Session invalide" });
  }
}

app.post("/api/auth/setup", async (req, res) => {
  const { email, password, setupKey } = req.body;

  if (!process.env.ADMIN_SETUP_KEY ||
      setupKey !== process.env.ADMIN_SETUP_KEY) {
    return res.status(403).json({
      error: "Clé de configuration invalide"
    });
  }

  if (!email || !password || password.length < 12) {
    return res.status(400).json({
      error: "Email obligatoire et mot de passe de 12 caractères minimum"
    });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(742196)");

    const existing = await client.query(
      "SELECT id FROM admins LIMIT 1"
    );

    if (existing.rows.length > 0) {
      await client.query("ROLLBACK");
      return res.status(409).json({
        error: "Un administrateur existe déjà"
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    await client.query(
      "INSERT INTO admins (email, password_hash, role) VALUES ($1, $2, $3)",
      [email.toLowerCase().trim(), passwordHash, "admin"]
    );

    await client.query("COMMIT");

    res.status(201).json({
      message: "Premier administrateur créé"
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Erreur création administrateur:", error.message);
    res.status(500).json({
      error: "Erreur lors de la création"
    });
  } finally {
    client.release();
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    if (!SECRET) {
      return res.status(503).json({
        error: "Authentification non configurée"
      });
    }

    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        error: "Email et mot de passe obligatoires"
      });
    }

    const result = await pool.query(
      "SELECT id, email, password_hash, role FROM admins WHERE email = $1",
      [email]
    );

    if (
      !result.rows.length ||
      !(await bcrypt.compare(password, result.rows[0].password_hash))
    ) {
      return res.status(401).json({
        error: "Identifiants incorrects"
      });
    }

    const admin = result.rows[0];

    const token = jwt.sign(
      {
        id: admin.id,
        email: admin.email,
        role: admin.role
      },
      SECRET,
      { expiresIn: "8h" }
    );

    res.json({
      token,
      admin: {
        id: admin.id,
        email: admin.email,
        role: admin.role
      }
    });
  } catch (error) {
    console.error("Erreur connexion administrateur:", error.message);
    res.status(500).json({
      error: "Erreur de connexion"
    });
  }
});

app.get("/api/:collection", async (req, res) => {
  const name = req.params.collection;

  if (
    !collections.includes(name) ||
    ["messages", "orders"].includes(name)
  ) {
    return res.status(404).json({ error: "Introuvable" });
  }

  try {
    const result = await pool.query(
      `SELECT * FROM ${name} ORDER BY id DESC`
    );

    res.json(result.rows);
  } catch (error) {
    console.error(`Erreur lecture ${name}:`, error.message);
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
  } catch (error) {
    console.error(`Erreur admin lecture ${name}:`, error.message);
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
      `INSERT INTO ${name} (data) VALUES ($1::jsonb) RETURNING id`,
      [JSON.stringify(req.body)]
    );

    res.status(201).json({
      id: result.rows[0].id
    });
  } catch (error) {
    console.error(`Erreur enregistrement ${name}:`, error.message);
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
      `INSERT INTO ${name} (data) VALUES ($1::jsonb) RETURNING *`,
      [JSON.stringify(req.body)]
    );

    res.status(201).json(result.rows[0]);
  } catch (error) {
    console.error(`Erreur admin enregistrement ${name}:`, error.message);
    res.status(500).json({ error: "Erreur serveur" });
  }
});

async function startServer() {
  try {
    await initializeDatabase();

    app.listen(PORT, () => {
      console.log(`Galerie CIA server running on port ${PORT}`);
    });
  } catch (error) {
    console.error("Erreur initialisation base de données:", error.message);
    process.exit(1);
  }
}

startServer();
app.get("/admin", (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html lang="fr">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>Connexion Admin - Galerie CIA</title>
    </head>
    <body>
      <h2>Administration Galerie CIA</h2>
      <form id="loginForm">
        <p><input type="email" id="email" placeholder="Adresse email" required></p>
        <p><input type="password" id="password" placeholder="Mot de passe" required></p>
        <button type="submit">Se connecter</button>
      </form>
      <p id="result"></p>

      <script>
        document.getElementById("loginForm").addEventListener("submit", async (e) => {
          e.preventDefault();
          const result = document.getElementById("result");
          result.textContent = "Connexion en cours...";

          try {
            const response = await fetch("/api/auth/login", {
              method: "POST",
              headers: {"Content-Type": "application/json"},
              body: JSON.stringify({
                email: document.getElementById("email").value,
                password: document.getElementById("password").value
              })
            });

            const data = await response.json();

            if (response.ok && data.token) {
              sessionStorage.setItem("galerieCIA_token", data.token);
              result.textContent = "Connexion réussie !";
            } else {
              result.textContent = data.error || "Identifiants incorrects.";
            }
          } catch {
            result.textContent = "Erreur de connexion au serveur.";
          }
        });
      </script>
    </body>
    </html>
  `);
});
