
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
app.put("/api/admin/:collection/:id", authenticate, async (req, res) => {
  const name = req.params.collection;
  const id = req.params.id;

  if (!collections.includes(name)) {
    return res.status(404).json({ error: "Introuvable" });
  }

  try {
    const result = await pool.query(
      `UPDATE ${name} SET data = $1::jsonb WHERE id = $2 RETURNING *`,
      [JSON.stringify(req.body), id]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({ error: "Fiche introuvable" });
    }

    res.json(result.rows[0]);
  } catch (error) {
    console.error("Erreur modification :", error.message);
    res.status(500).json({ error: "Erreur serveur" });
  }
});
app.delete("/api/admin/:collection/:id", authenticate, async (req, res) => {
  const name = req.params.collection;
  const id = req.params.id;

  if (!collections.includes(name)) {
    return res.status(404).json({ error: "Introuvable" });
  }

  try {
    const result = await pool.query(
      `DELETE FROM ${name} WHERE id = $1 RETURNING id`,
      [id]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({ error: "Fiche introuvable" });
    }

    res.json({ message: "Fiche supprimée avec succès." });
  } catch (error) {
    console.error("Erreur suppression :", error.message);
    res.status(500).json({ error: "Erreur serveur" });
  }
});
async function startServer() {
  try {
    await initializeDatabase();

    app.listen(PORT, () => {
      console.log(`Galerie CIA server running on port ${PORT}`);
    });
  } catch  {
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
      <style>
:root {
  --cia-blue: #123b67;
  --cia-green: #16845b;
  --cia-text: #203247;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px 16px 40px;
  font-family: Arial, sans-serif;
  background: linear-gradient(135deg, #eaf2f8, #edf7f1);
  color: var(--cia-text);
}
h2 {
  background: linear-gradient(120deg, #0b2745, var(--cia-blue));
  color: white;
  padding: 22px;
  border-radius: 16px;
  max-width: 900px;
  margin: 0 auto 22px;
}
form, #dashboard {
  max-width: 900px;
  margin: 18px auto;
  background: white;
  border: 1px solid #dce8ed;
  border-radius: 16px;
  padding: 20px;
  box-shadow: 0 8px 24px rgba(15,50,80,.07);
}
input, textarea, select {
  width: 100%;
  max-width: 100%;
  padding: 13px;
  margin: 7px 0;
  border: 1px solid #cbd9e1;
  border-radius: 10px;
  font: inherit;
}
textarea { min-height: 100px; }
button {
  border: 0;
  border-radius: 10px;
  padding: 12px 18px;
  margin: 6px;
  background: var(--cia-green);
  color: white;
  font-weight: bold;
  cursor: pointer;
}
button:hover { background: #106c49; }
#logout { background: var(--cia-blue); }
h3 {
  color: var(--cia-blue);
  border-left: 5px solid var(--cia-green);
  padding-left: 12px;
}
@media (max-width: 600px) {
  body { padding: 14px 10px; }
  form, #dashboard { padding: 15px; }
  button { width: 100%; margin: 6px 0; }
}
</style>
      <title>Administration Galerie CIA</title>
    </head>
    <body>
      <h2>Administration Galerie CIA</h2>

      <form id="loginForm">
        <p><input type="email" id="email" placeholder="Adresse email" required></p>
        <p><input type="password" id="password" placeholder="Mot de passe" required></p>
        <button type="submit">Se connecter</button>
      </form>

      <p id="result"></p>

      
<section id="dashboard" hidden>
  <h2>Tableau de bord</h2>

  <h3>Gestion des artistes</h3>
  <form id="artistForm">
    <p><input id="artistName" placeholder="Nom de l'artiste" required></p>
    <p><input id="artistCountry" placeholder="Pays"></p>
    <p><textarea id="artistBio" placeholder="Biographie"></textarea></p>
    <p><input id="artistPhoto" placeholder="Lien du portrait"></p>
    <button type="submit">Enregistrer l'artiste</button>
  </form>
  <p id="artistMessage"></p>
  <div id="artists">Chargement...</div>

  <h3>Gestion des œuvres</h3>
  <form id="artworkForm">
    <p><input id="artworkTitle" placeholder="Titre de l'œuvre" required></p>
    <p><input id="artworkArtist" placeholder="Nom de l'artiste" required></p>
    <p><input id="artworkTechnique" placeholder="Technique"></p>
    <p><input id="artworkDimensions" placeholder="Dimensions"></p>
    <p><input id="artworkPrice" type="number" placeholder="Prix en FCFA"></p>
    <p><input id="artworkYear" type="number" placeholder="Année"></p>
    <p><input id="artworkPhoto" placeholder="Lien de la photo de l'œuvre"></p>
    <p><textarea id="artworkDescription" placeholder="Description de l'œuvre"></textarea></p>
    <button type="submit">Enregistrer l'œuvre</button>
  </form>
  <p id="artworkMessage"></p>
  <div id="artworks">Les œuvres apparaîtront ici.</div>

  <h3>Gestion des expositions</h3>
  <form id="exhibitionForm">
    <p><input id="exhibitionTitle" placeholder="Titre de l'exposition" required></p>
    <p><input id="exhibitionDate" placeholder="Date"></p>
    <p><input id="exhibitionPlace" placeholder="Lieu"></p>
    <p><input id="exhibitionImage" placeholder="Lien de l'affiche"></p>
    <p><textarea id="exhibitionDescription" placeholder="Description"></textarea></p>
    <button type="submit">Enregistrer l'exposition</button>
  </form>
  <p id="exhibitionMessage"></p>
  <div id="exhibitions"></div>

  <h3>Gestion des actualités</h3>
  <form id="newsForm">
    <p><input id="newsTitle" placeholder="Titre de l'actualité" required></p>
    <p><input id="newsDate" placeholder="Date"></p>
    <p><input id="newsImage" placeholder="Lien de la photo"></p>
    <p><textarea id="newsDescription" placeholder="Contenu de l'actualité"></textarea></p>
    <button type="submit">Publier l'actualité</button>
  </form>
  <p id="newsMessage"></p>
  <div id="news"></div>

  <h3>Messages reçus</h3>
  <div id="messages">Chargement des messages...</div>

  <button id="logout">Se déconnecter</button>
</section>


      <script>
        const form = document.getElementById("loginForm");
        const result = document.getElementById("result");
        const dashboard = document.getElementById("dashboard");
        
// ===== GESTION DES EXPOSITIONS, ACTUALITÉS ET MESSAGES =====

async function loadCollection(collection, areaId, token) {
  const area = document.getElementById(areaId);
  if (!area) return;

  try {
    const response = await fetch("/api/admin/" + collection, {
      headers: { "Authorization": "Bearer " + token }
    });

    if (!response.ok) {
      area.textContent = "Impossible de charger les données.";
      return;
    }

    const records = await response.json();
    area.innerHTML = "";

    if (!records.length) {
      area.textContent = "Aucun élément enregistré.";
      return;
    }

    records.forEach(record => {
      const data = record.data || {};
      const item = document.createElement("div");
      const title = document.createElement("h4");
      title.textContent = data.title || data.name || "Sans titre";

      const description = document.createElement("p");
      description.textContent =
        data.description || data.message || "";

      const edit = document.createElement("button");
      edit.textContent = "Modifier";

      edit.onclick = async () => {
        const updated = {};

        for (const field of Object.keys(data)) {
          const value = prompt(
            "Modifier " + field + " :",
            data[field] ?? ""
          );

          if (value === null) return;
          updated[field] = value;
        }

        const result = await fetch(
          "/api/admin/" + collection + "/" + record.id,
          {
            method: "PUT",
            headers: {
              "Content-Type": "application/json",
              "Authorization": "Bearer " + token
            },
            body: JSON.stringify(updated)
          }
        );

        if (result.ok) {
          alert("Modification enregistrée !");
          await loadCollection(collection, areaId, token);
        } else {
          alert("Erreur de modification.");
        }
      };

      const remove = document.createElement("button");
      remove.textContent = "Supprimer";

      remove.onclick = async () => {
        if (!confirm("Confirmer la suppression ?")) return;

        const result = await fetch(
          "/api/admin/" + collection + "/" + record.id,
          {
            method: "DELETE",
            headers: {
              "Authorization": "Bearer " + token
            }
          }
        );

        if (result.ok) {
          alert("Suppression effectuée !");
          await loadCollection(collection, areaId, token);
        } else {
          alert("Erreur de suppression.");
        }
      };

      item.appendChild(title);
      item.appendChild(description);
      item.appendChild(edit);
      item.appendChild(remove);
      area.appendChild(item);
    });
  } catch (error) {
    area.textContent = "Erreur de connexion.";
  }
}

async function loadExhibitions(token) {
  await loadCollection("exhibitions", "exhibitions", token);
}

async function loadNews(token) {
  await loadCollection("news", "news", token);
}

async function loadMessages(token) {
  await loadCollection("messages", "messages", token);
}

function connectCollectionForm(formId, collection, fields, messageId, loader) {
  const formElement = document.getElementById(formId);
  if (!formElement) return;

  formElement.addEventListener("submit", async event => {
    event.preventDefault();

    const token = sessionStorage.getItem("galerieCIA_token");
    const data = {};

    fields.forEach(([key, inputId]) => {
  data[key] = document.getElementById(inputId).value.trim();
});

    const message = document.getElementById(messageId);

    try {
      const response = await fetch("/api/admin/" + collection, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": "Bearer " + token
        },
        body: JSON.stringify(data)
      });

      if (response.ok) {
        message.textContent = "Enregistrement réussi !";
        formElement.reset();
        await loader(token);
      } else {
        message.textContent = "Erreur d'enregistrement.";
      }
    } catch {
      message.textContent = "Erreur de connexion au serveur.";
    }
  });
}



document.getElementById("artworkForm").addEventListener("submit", async (e) => {
  e.preventDefault();

  const token = sessionStorage.getItem("galerieCIA_token");
  const message = document.getElementById("artworkMessage");

  try {
    const response = await fetch("/api/admin/artworks", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + token
      },
      body: JSON.stringify({
        title: document.getElementById("artworkTitle").value,
        artist: document.getElementById("artworkArtist").value,
        technique: document.getElementById("artworkTechnique").value,
        dimensions: document.getElementById("artworkDimensions").value,
        price: document.getElementById("artworkPrice").value,
        year: document.getElementById("artworkYear").value,
        photo: document.getElementById("artworkPhoto").value,
        description: document.getElementById("artworkDescription").value
      })
    });

    const data = await response.json();

    if (response.ok) {
      message.textContent = "Œuvre enregistrée avec succès !";
      document.getElementById("artworkForm").reset();
      await loadArtworks(token);
    } else {
      message.textContent = data.error || "Erreur d'enregistrement.";
    }
  } catch (error) {
    message.textContent = "Erreur de connexion au serveur.";
  }
});
connectCollectionForm(
  "exhibitionForm",
  "exhibitions",
  [
    ["title", "exhibitionTitle"],
    ["date", "exhibitionDate"],
    ["place", "exhibitionPlace"],
    ["image", "exhibitionImage"],
    ["description", "exhibitionDescription"]
  ],
  "exhibitionMessage",
  loadExhibitions
);

connectCollectionForm(
  "newsForm",
  "news",
  [
    ["title", "newsTitle"],
    ["date", "newsDate"],
    ["image", "newsImage"],
    ["description", "newsDescription"]
  ],
  "newsMessage",
  loadNews
);
document.getElementById("artistForm").addEventListener("submit", async (e) => {
  e.preventDefault();

  const token = sessionStorage.getItem("galerieCIA_token");
  const message = document.getElementById("artistMessage");

  try {
    const response = await fetch("/api/admin/artists", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + token
      },
      body: JSON.stringify({
        name: document.getElementById("artistName").value,
        country: document.getElementById("artistCountry").value,
        biography: document.getElementById("artistBio").value,
        photo: document.getElementById("artistPhoto").value
      })
    });

    const data = await response.json();

    if (response.ok) {
      message.textContent = "Artiste enregistré avec succès !";
      document.getElementById("artistForm").reset();
      await loadArtists(token);
    } else {
      message.textContent = data.error || "Erreur d'enregistrement.";
    }
  } catch {
    message.textContent = "Erreur de connexion au serveur.";
  }
});
        async function loadArtists(token) {
          const response = await fetch("/api/admin/artists", {
            headers: { "Authorization": "Bearer " + token }
          });

          if (!response.ok) {
            document.getElementById("artists").textContent =
              "Impossible de charger les artistes.";
            return;
          }

          const artists = await response.json();
          const area = document.getElementById("artists");
          area.innerHTML = "";

          if (artists.length === 0) {
            area.textContent = "Aucun artiste enregistré pour le moment.";
            return;
          }
artists.forEach(artist => {
  const item = document.createElement("div");

  const name = document.createElement("h4");
  name.textContent = artist.data.name || "Artiste sans nom";

  const country = document.createElement("p");
  country.textContent = artist.data.country || "";

  const edit = document.createElement("button");
  edit.textContent = "Modifier";

  edit.onclick = async () => {
    const newName = prompt("Nom de l'artiste :", artist.data.name || "");
    if (newName === null) return;

    const newCountry = prompt("Pays :", artist.data.country || "");
    if (newCountry === null) return;

    const newBio = prompt("Biographie :", artist.data.biography || "");
    if (newBio === null) return;

    const newPhoto = prompt("Lien du portrait :", artist.data.photo || "");
    if (newPhoto === null) return;

    const response = await fetch("/api/admin/artists/" + artist.id, {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + token
      },
      body: JSON.stringify({
        name: newName,
        country: newCountry,
        biography: newBio,
        photo: newPhoto
      })
    });

    if (response.ok) {
      alert("Artiste modifié !");
      await loadArtists(token);
    } else {
      alert("Erreur lors de la modification.");
    }
  };

  const remove = document.createElement("button");
  remove.textContent = "Supprimer";

  remove.onclick = async () => {
    if (!confirm("Confirmer la suppression de cet artiste ?")) return;

    const response = await fetch("/api/admin/artists/" + artist.id, {
      method: "DELETE",
      headers: {
        "Authorization": "Bearer " + token
      }
    });

    if (response.ok) {
      alert("Artiste supprimé !");
      await loadArtists(token);
    } else {
      alert("Erreur lors de la suppression.");
    }
  };

  item.appendChild(name);
  item.appendChild(country);
  item.appendChild(edit);
  item.appendChild(remove);
  area.appendChild(item);
});
  
        }
async function loadArtworks(token) {
  const response = await fetch("/api/admin/artworks", {
    headers: { "Authorization": "Bearer " + token }
  });

  const area = document.getElementById("artworks");

  if (!response.ok) {
    area.textContent = "Impossible de charger les œuvres.";
    return;
  }

  const artworks = await response.json();
  area.innerHTML = "";

  if (artworks.length === 0) {
    area.textContent = "Aucune œuvre enregistrée pour le moment.";
    return;
  }

  artworks.forEach(artwork => {
    const info = artwork.data || {};
    const item = document.createElement("div");

    const title = document.createElement("h4");
    title.textContent = info.title || "Œuvre sans titre";

    const details = document.createElement("p");
    details.textContent =
      "Artiste : " + (info.artist || "") +
      " | Technique : " + (info.technique || "") +
      " | Dimensions : " + (info.dimensions || "") +
      " | Prix : " + (info.price || "") + " FCFA" +
      " | Année : " + (info.year || "");

    const description = document.createElement("p");
    description.textContent = info.description || "";

    item.appendChild(title);
    item.appendChild(details);
    item.appendChild(description);

    if (info.photo) {
      const photo = document.createElement("img");
      photo.src = info.photo;
      photo.alt = info.title || "Photo de l'œuvre";
      photo.style.maxWidth = "200px";
      item.appendChild(photo);
    }

    const edit = document.createElement("button");
    edit.textContent = "Modifier";

    edit.onclick = async () => {
      const newTitle = prompt("Titre :", info.title || "");
      if (newTitle === null) return;

      const newArtist = prompt("Artiste :", info.artist || "");
      if (newArtist === null) return;

      const newTechnique = prompt("Technique :", info.technique || "");
      if (newTechnique === null) return;

      const newDimensions = prompt("Dimensions :", info.dimensions || "");
      if (newDimensions === null) return;

      const newPrice = prompt("Prix en FCFA :", info.price || "");
      if (newPrice === null) return;

      const newYear = prompt("Année :", info.year || "");
      if (newYear === null) return;

      const newPhoto = prompt("Lien de la photo :", info.photo || "");
      if (newPhoto === null) return;

      const newDescription = prompt("Description :", info.description || "");
      if (newDescription === null) return;

      const updateResponse = await fetch(
        "/api/admin/artworks/" + artwork.id,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + token
          },
          body: JSON.stringify({
            title: newTitle,
            artist: newArtist,
            technique: newTechnique,
            dimensions: newDimensions,
            price: newPrice,
            year: newYear,
            photo: newPhoto,
            description: newDescription
          })
        }
      );

      if (updateResponse.ok) {
        alert("Œuvre modifiée !");
        await loadArtworks(token);
      } else {
        alert("Erreur lors de la modification.");
      }
    };

    const remove = document.createElement("button");
    remove.textContent = "Supprimer";

    remove.onclick = async () => {
      if (!confirm("Confirmer la suppression de cette œuvre ?")) return;

      const deleteResponse = await fetch(
        "/api/admin/artworks/" + artwork.id,
        {
          method: "DELETE",
          headers: {
            "Authorization": "Bearer " + token
          }
        }
      );

      if (deleteResponse.ok) {
        alert("Œuvre supprimée !");
        await loadArtworks(token);
      } else {
        alert("Erreur lors de la suppression.");
      }
    };

    item.appendChild(edit);
    item.appendChild(remove);
    area.appendChild(item);
  });
}
        form.addEventListener("submit", async (e) => {
          e.preventDefault();
          result.textContent = "Connexion en cours...";

          try {
            const response = await fetch("/api/auth/login", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                email: document.getElementById("email").value,
                password: document.getElementById("password").value
              })
            });

            const data = await response.json();

            if (response.ok && data.token) {
              sessionStorage.setItem("galerieCIA_token", data.token);
              form.hidden = true;
              result.textContent = "";
              dashboard.hidden = false;
              await loadArtists(data.token);
await loadArtworks(data.token);
await loadExhibitions(data.token);
await loadNews(data.token);
await loadMessages(data.token);
            } else {
              result.textContent = data.error || "Identifiants incorrects.";
            }
          } catch {
            result.textContent = "Erreur de connexion au serveur.";
          }
        });

        document.getElementById("logout").addEventListener("click", () => {
          sessionStorage.removeItem("galerieCIA_token");
          location.reload();
        });
      </script>
    </body>
    </html>
  `);
});
