import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";

const app = express();
const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || "./data";
const DB_FILE = path.join(DATA_DIR, "chats.json");
const APP_PASSWORD = process.env.APP_PASSWORD;
const XAI_API_KEY = process.env.XAI_API_KEY;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");

if (!APP_PASSWORD || !XAI_API_KEY) {
  console.warn("Set APP_PASSWORD and XAI_API_KEY in your hosting environment.");
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "2mb" }));
app.use(express.static("public"));
app.use("/api/", rateLimit({ windowMs: 60_000, limit: 90 }));

function sign(value) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(value).digest("hex");
}
function authenticated(req) {
  const token = req.headers.cookie?.split(";").map(x => x.trim()).find(x => x.startsWith("rp_session="))?.slice(11);
  if (!token) return false;
  const [value, mac] = token.split(".");
  if (!value || !mac) return false;
  const expected = sign(value);
  return crypto.timingSafeEqual(Buffer.from(mac), Buffer.from(expected)) && value === "private";
}
function requireAuth(req, res, next) {
  if (!authenticated(req)) return res.status(401).json({ error: "Сначала войдите в свой кабинет." });
  next();
}
async function readDb() {
  await fs.mkdir(DATA_DIR, { recursive: true });
  try { return JSON.parse(await fs.readFile(DB_FILE, "utf8")); }
  catch { return { chats: [] }; }
}
async function writeDb(db) {
  await fs.mkdir(DATA_DIR, { recursive: true });
  const temp = DB_FILE + ".tmp";
  await fs.writeFile(temp, JSON.stringify(db, null, 2), "utf8");
  await fs.rename(temp, DB_FILE);
}
app.post("/api/login", (req, res) => {
  if (!APP_PASSWORD || req.body?.password !== APP_PASSWORD) {
    return res.status(401).json({ error: "Неверный пароль." });
  }
  const value = "private";
  res.setHeader("Set-Cookie", `rp_session=${value}.${sign(value)}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=2592000`);
  res.json({ ok: true });
});
app.post("/api/logout", (_req, res) => {
  res.setHeader("Set-Cookie", "rp_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0");
  res.json({ ok: true });
});
app.get("/api/me", (req, res) => res.json({ authenticated: authenticated(req) }));

app.get("/api/chats", requireAuth, async (_req, res) => {
  const db = await readDb();
  res.json(db.chats.sort((a,b) => b.updatedAt - a.updatedAt));
});
app.post("/api/chats", requireAuth, async (req, res) => {
  const db = await readDb();
  const chat = {
    id: crypto.randomUUID(),
    title: String(req.body?.title || "Новая ролка").slice(0, 100),
    systemPrompt: String(req.body?.systemPrompt || ""),
    characterNotes: String(req.body?.characterNotes || ""),
    model: String(req.body?.model || "grok-4.7"),
    temperature: Number.isFinite(req.body?.temperature) ? Math.min(2, Math.max(0, req.body.temperature)) : 0.9,
    maxTokens: Number.isFinite(req.body?.maxTokens) ? Math.min(16000, Math.max(256, req.body.maxTokens)) : 6000,
    messages: [],
    createdAt: Date.now(), updatedAt: Date.now()
  };
  db.chats.push(chat);
  await writeDb(db);
  res.json(chat);
});
app.put("/api/chats/:id", requireAuth, async (req, res) => {
  const db = await readDb();
  const chat = db.chats.find(x => x.id === req.params.id);
  if (!chat) return res.status(404).json({ error: "Чат не найден." });
  for (const key of ["title", "systemPrompt", "characterNotes", "model", "temperature", "maxTokens", "messages"]) {
    if (req.body?.[key] !== undefined) chat[key] = req.body[key];
  }
  chat.title = String(chat.title || "Новая ролка").slice(0, 100);
  chat.updatedAt = Date.now();
  await writeDb(db);
  res.json(chat);
});
app.delete("/api/chats/:id", requireAuth, async (req, res) => {
  const db = await readDb();
  db.chats = db.chats.filter(x => x.id !== req.params.id);
  await writeDb(db);
  res.json({ ok: true });
});
app.get("/api/models", requireAuth, async (_req, res) => {
  try {
    const r = await fetch("https://api.x.ai/v1/models", { headers: { Authorization: `Bearer ${XAI_API_KEY}` } });
    const data = await r.json();
    if (!r.ok) return res.status(r.status).json({ error: data.error?.message || "Не удалось получить модели Grok." });
    res.json((data.data || []).map(x => x.id).filter(Boolean).sort());
  } catch { res.status(502).json({ error: "Не удалось связаться с xAI." }); }
});
app.post("/api/chat", requireAuth, async (req, res) => {
  if (!XAI_API_KEY) return res.status(503).json({ error: "На сервере не задан XAI_API_KEY." });
  const { model, messages, temperature = 0.9, max_tokens = 6000 } = req.body || {};
  if (!Array.isArray(messages) || messages.length === 0) return res.status(400).json({ error: "Нет сообщений для отправки." });
  const safeMessages = messages.slice(-80).map(m => ({
    role: ["system", "user", "assistant"].includes(m.role) ? m.role : "user",
    content: String(m.content ?? "").slice(0, 100000)
  }));
  try {
    const r = await fetch("https://api.x.ai/v1/chat/completions", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${XAI_API_KEY}` },
      body: JSON.stringify({
        model: String(model || "grok-4.7"),
        messages: safeMessages,
        temperature: Math.min(2, Math.max(0, Number(temperature) || 0.9)),
        max_tokens: Math.min(16000, Math.max(256, Number(max_tokens) || 6000))
      }),
      signal: AbortSignal.timeout(180000)
    });
    const data = await r.json();
    if (!r.ok) return res.status(r.status).json({ error: data.error?.message || "Ошибка ответа Grok." });
    res.json({ content: data.choices?.[0]?.message?.content || "", usage: data.usage || null });
  } catch (e) {
    res.status(502).json({ error: e.name === "TimeoutError" ? "Grok отвечает слишком долго. Попробуй ещё раз." : "Не удалось связаться с Grok API." });
  }
});

app.get("*", (_req, res) => res.sendFile(path.resolve("public/index.html")));
app.listen(PORT, () => console.log(`Roleplay chat listening on ${PORT}`));
