// Base d'un business en ligne avec abonnement mobile money (Wave, Orange, MTN) via CinetPay.
// Lance: npm install && cp .env.example .env && npm start
require("dotenv").config();
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const crypto = require("crypto");

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static("public"));
const db = new Database("data.db");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, phone TEXT UNIQUE, password TEXT,
  expires_at INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS dettes (
  id INTEGER PRIMARY KEY, user_id INTEGER, client TEXT,
  amount INTEGER, note TEXT, created_at INTEGER
);
CREATE TABLE IF NOT EXISTS produits (
  id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT, price INTEGER, description TEXT
);
CREATE TABLE IF NOT EXISTS payments (
  id TEXT PRIMARY KEY, user_id INTEGER, plan TEXT,
  amount INTEGER, status TEXT DEFAULT 'PENDING'
);`);

for (const col of ["shop_name TEXT", "slug TEXT", "whatsapp TEXT"]) {
  try { db.exec("ALTER TABLE users ADD COLUMN " + col); } catch {}
}
const esc = (t) => String(t ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// Tes offres (prix en FCFA, durée en jours)
const PLANS = {
  mensuel: { amount: 1000, days: 30 },
  trimestriel: { amount: 2500, days: 90 },
  annuel: { amount: 9000, days: 365 },
};

const sign = (u) => jwt.sign({ id: u.id }, process.env.JWT_SECRET, { expiresIn: "30d" });

function auth(req, res, next) {
  try {
    const token = (req.headers.authorization || "").replace("Bearer ", "");
    req.user = db.prepare("SELECT * FROM users WHERE id=?").get(jwt.verify(token, process.env.JWT_SECRET).id);
    if (!req.user) throw new Error();
    next();
  } catch { res.status(401).json({ error: "Connexion requise" }); }
}

function abonne(req, res, next) {
  if (req.user.expires_at > Date.now()) return next();
  res.status(402).json({ error: "Abonnement expiré. Veuillez renouveler." });
}

// 1. Inscription / connexion
app.post("/register", (req, res) => {
  const { phone, password } = req.body;
  if (!phone || !password) return res.status(400).json({ error: "Champs manquants" });
  try {
    const r = db.prepare("INSERT INTO users (phone, password, expires_at) VALUES (?,?,?)")
      .run(phone, bcrypt.hashSync(password, 10), Date.now() + 7 * 86400000); // 7 jours d'essai
    res.json({ token: sign({ id: r.lastInsertRowid }) });
  } catch { res.status(409).json({ error: "Numéro déjà utilisé" }); }
});

app.post("/login", (req, res) => {
  const u = db.prepare("SELECT * FROM users WHERE phone=?").get(req.body.phone);
  if (!u || !bcrypt.compareSync(req.body.password || "", u.password))
    return res.status(401).json({ error: "Identifiants incorrects" });
  res.json({ token: sign(u) });
});

// 2. Lancer un paiement d'abonnement
app.post("/subscribe", auth, async (req, res) => {
  const plan = PLANS[req.body.plan];
  if (!plan) return res.status(400).json({ error: "Offre inconnue" });
  const id = "TX" + crypto.randomBytes(8).toString("hex");
  db.prepare("INSERT INTO payments (id,user_id,plan,amount) VALUES (?,?,?,?)")
    .run(id, req.user.id, req.body.plan, plan.amount);

  const r = await fetch("https://api-checkout.cinetpay.com/v2/payment", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      apikey: process.env.CINETPAY_APIKEY,
      site_id: process.env.CINETPAY_SITE_ID,
      transaction_id: id,
      amount: plan.amount,
      currency: "XOF",
      description: "Abonnement " + req.body.plan,
      notify_url: process.env.BASE_URL + "/webhook",
      return_url: process.env.BASE_URL + "/merci",
      channels: "MOBILE_MONEY",
      customer_name: "Client",
      customer_surname: req.user.phone,
    }),
  });
  const data = await r.json();
  if (!data.data?.payment_url) return res.status(502).json({ error: "Paiement indisponible", details: data });
  res.json({ payment_url: data.data.payment_url }); // redirige l'utilisateur ici
});

// 3. Webhook: CinetPay confirme le paiement. On re-vérifie TOUJOURS auprès de l'API.
app.post("/webhook", async (req, res) => {
  const id = req.body.cpm_trans_id;
  const pay = db.prepare("SELECT * FROM payments WHERE id=?").get(id);
  if (!pay || pay.status === "PAID") return res.sendStatus(200);

  const r = await fetch("https://api-checkout.cinetpay.com/v2/payment/check", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      apikey: process.env.CINETPAY_APIKEY,
      site_id: process.env.CINETPAY_SITE_ID,
      transaction_id: id,
    }),
  });
  const data = await r.json();
  if (data.data?.status === "ACCEPTED" && Number(data.data.amount) === pay.amount) {
    const u = db.prepare("SELECT expires_at FROM users WHERE id=?").get(pay.user_id);
    const start = Math.max(Date.now(), u.expires_at); // le renouvellement s'ajoute
    const end = start + PLANS[pay.plan].days * 86400000;
    db.prepare("UPDATE users SET expires_at=? WHERE id=?").run(end, pay.user_id);
    db.prepare("UPDATE payments SET status='PAID' WHERE id=?").run(id);
  }
  res.sendStatus(200);
});

// 4. Ardoise: carnet de dettes (réservé aux abonnés)
// amount > 0 = le client doit de l'argent ; amount < 0 = le client a payé
app.post("/dettes", auth, abonne, (req, res) => {
  const amount = parseInt(req.body.amount, 10);
  const client = (req.body.client || "").trim();
  if (!client || !amount) return res.status(400).json({ error: "Client et montant requis" });
  db.prepare("INSERT INTO dettes (user_id,client,amount,note,created_at) VALUES (?,?,?,?,?)")
    .run(req.user.id, client, amount, req.body.note || "", Date.now());
  res.json({ ok: true });
});

app.get("/dettes", auth, abonne, (req, res) => {
  const clients = db.prepare(
    "SELECT client, SUM(amount) AS solde FROM dettes WHERE user_id=? GROUP BY client HAVING solde != 0 ORDER BY solde DESC"
  ).all(req.user.id);
  res.json({ total: clients.reduce((t, c) => t + c.solde, 0), clients });
});

// 6. Boutique en ligne: le vendeur abonné a un lien public à partager
app.post("/boutique", auth, abonne, (req, res) => {
  const name = (req.body.shop_name || "").trim();
  const whatsapp = (req.body.whatsapp || "").replace(/\D/g, "");
  if (!name || !whatsapp) return res.status(400).json({ error: "Nom et numéro WhatsApp requis" });
  let slug = name.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "boutique";
  if (db.prepare("SELECT 1 FROM users WHERE slug=? AND id!=?").get(slug, req.user.id)) slug += "-" + req.user.id;
  db.prepare("UPDATE users SET shop_name=?, slug=?, whatsapp=? WHERE id=?").run(name, slug, whatsapp, req.user.id);
  res.json({ lien: process.env.BASE_URL + "/b/" + slug });
});

app.post("/produits", auth, abonne, (req, res) => {
  const price = parseInt(req.body.price, 10);
  if (!req.body.name || !price) return res.status(400).json({ error: "Nom et prix requis" });
  db.prepare("INSERT INTO produits (user_id,name,price,description) VALUES (?,?,?,?)")
    .run(req.user.id, req.body.name.trim(), price, req.body.description || "");
  res.json({ ok: true });
});

app.get("/produits", auth, (req, res) => {
  res.json({
    produits: db.prepare("SELECT * FROM produits WHERE user_id=? ORDER BY id DESC").all(req.user.id),
    boutique: req.user.slug ? { nom: req.user.shop_name, lien: process.env.BASE_URL + "/b/" + req.user.slug } : null,
  });
});

app.delete("/produits/:id", auth, abonne, (req, res) => {
  db.prepare("DELETE FROM produits WHERE id=? AND user_id=?").run(req.params.id, req.user.id);
  res.json({ ok: true });
});

// Page publique de la boutique (les acheteurs ne paient rien). Visible seulement si le vendeur est abonné.
app.get("/b/:slug", (req, res) => {
  const v = db.prepare("SELECT * FROM users WHERE slug=?").get(req.params.slug);
  const head = '<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><style>body{font-family:system-ui,sans-serif;max-width:480px;margin:auto;padding:16px}.p{border:1px solid #8884;border-radius:12px;padding:12px;margin:10px 0}a.b{display:block;background:#25d366;color:#fff;text-align:center;padding:12px;border-radius:8px;text-decoration:none;font-weight:600;margin-top:8px}</style>';
  if (!v || v.expires_at < Date.now()) return res.status(404).send(head + "<h2>Boutique indisponible</h2>");
  const items = db.prepare("SELECT * FROM produits WHERE user_id=? ORDER BY id DESC").all(v.id).map((p) => {
    const msg = encodeURIComponent("Bonjour, je veux commander : " + p.name + " (" + p.price + " FCFA)");
    return `<div class="p"><b>${esc(p.name)}</b><div>${esc(p.description)}</div><div><b>${p.price.toLocaleString("fr-FR")} FCFA</b></div><a class="b" href="https://wa.me/${v.whatsapp}?text=${msg}">Commander sur WhatsApp</a></div>`;
  }).join("") || "<p>Aucun produit pour l'instant.</p>";
  res.send(`<!DOCTYPE html><html lang="fr"><head>${head}<title>${esc(v.shop_name)}</title></head><body><h1>${esc(v.shop_name)}</h1>${items}</body></html>`);
});

// 5. Statut de l'abonnement
app.get("/moi", auth, (req, res) =>
  res.json({ phone: req.user.phone, abonne: req.user.expires_at > Date.now(), expire_le: new Date(req.user.expires_at) }));

app.get("/merci", (_, res) => res.send("Merci ! Ton paiement est en cours de confirmation."));

app.listen(process.env.PORT || 3000, () => console.log("Serveur lancé"));
