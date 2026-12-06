const express = require("express"), http = require("http"), { Server } = require("socket.io");
const helmet = require("helmet"), session = require("express-session"), bcrypt = require("bcryptjs");
const crypto = require("crypto"), fs = require("fs"), mineflayer = require("mineflayer");

const app = express(), server = http.createServer(app), io = new Server(server);
const PORT = 3000, F = "data.json";
let db = { users: {}, accounts: [] };
try { db = JSON.parse(fs.readFileSync(F)); } catch {}
const save = () => fs.writeFileSync(F, JSON.stringify(db, null, 1));

const sess = session({
  secret: crypto.randomBytes(32).toString("hex"),
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "strict", secure: false }
});
app.use(helmet({ contentSecurityPolicy: false }), express.json(), sess, express.static("public"));
io.engine.use(sess);
io.use((s, n) => s.request.session?.user ? n() : n(new Error("auth")));

// ---------- AUTH (register cuma bisa sekali = owner) ----------
const auth = (q, s, n) => q.session.user ? n() : s.status(401).json({ error: "login dulu" });
app.post("/api/register", (q, s) => {
  if (Object.keys(db.users).length) return s.status(403).json({ error: "Register ditutup" });
  const { u, p } = q.body || {};
  if (!u || !p || p.length < 6) return s.status(400).json({ error: "Password min 6 karakter" });
  db.users[u] = bcrypt.hashSync(p, 10); save(); q.session.user = u; s.json({ ok: 1 });
});
app.post("/api/login", (q, s) => {
  const { u, p } = q.body || {};
  if (!db.users[u] || !bcrypt.compareSync(String(p), db.users[u])) return s.status(401).json({ error: "Username/password salah" });
  q.session.user = u; s.json({ ok: 1 });
});
app.post("/api/logout", (q, s) => q.session.destroy(() => s.json({ ok: 1 })));
app.get("/api/me", (q, s) => s.json({ user: q.session.user || null, canRegister: !Object.keys(db.users).length }));

// ---------- BOT ----------
const bots = {};
const rt = id => bots[id] || (bots[id] = { bot: null, run: false, logs: [], t: [], sh: null });
function log(id, m) {
  const r = rt(id), line = new Date().toLocaleTimeString("id-ID") + "  " + m;
  r.logs.push(line); if (r.logs.length > 150) r.logs.shift();
  io.emit("log", { id, line });
}
function clear(r) { r.t.forEach(x => { clearTimeout(x); clearInterval(x); }); r.t = []; clearInterval(r.sh); r.sh = null; }
function setShard(id) {
  const a = db.accounts.find(x => x.id === id), r = rt(id);
  clearInterval(r.sh); r.sh = null;
  if (!r.bot?.entity || !a?.shard?.on || !a.shard.target) return;
  const send = () => r.bot?.chat(String(a.shard.cmd || "/shards pay {target} {amount}")
    .replace("{target}", a.shard.target).replace("{amount}", a.shard.amount || 1));
  r.sh = setInterval(send, 3600000);
  log(id, "shard pay aktif tiap 1 jam -> " + a.shard.target);
}
function start(id) {
  const a = db.accounts.find(x => x.id === id), r = rt(id);
  if (!a || r.bot) return;
  r.run = true; r.reg = false; log(id, "connecting " + a.host + ":" + (a.port || 25565));
  const bot = mineflayer.createBot({
    host: a.host, port: +a.port || 25565, username: a.name,
    version: a.version || false, auth: "offline"
  });
  r.bot = bot;
  bot.once("spawn", () => {
    log(id, "spawn");
    let d = 0;
    if (a.pw) { r.t.push(setTimeout(() => bot.chat("/login " + a.pw), 2000)); d = 3000; }
    (a.cmds || []).forEach(c => { d += (+c.delay || 2) * 1000; r.t.push(setTimeout(() => bot.chat(c.cmd), d)); });
    setShard(id);
  });
  bot.on("message", m => {
    const t = m.toString(); log(id, t);
    if (a.pw && !r.reg && /\/register/i.test(t)) { r.reg = true; setTimeout(() => bot.chat("/register " + a.pw + " " + a.pw), 1500); log(id, "auto register"); }
  });
  bot.on("kicked", x => log(id, "kicked: " + JSON.stringify(x).slice(0, 150)));
  bot.on("error", e => log(id, "error: " + e.message));
  bot.on("end", () => {
    clear(r); r.bot = null; log(id, "disconnected");
    if (r.run) { log(id, "reconnect 10 detik..."); r.t.push(setTimeout(() => start(id), 10000)); }
  });
}
function stop(id) {
  const r = rt(id); r.run = false; clear(r);
  if (r.bot) r.bot.quit(); log(id, "stopped");
}
const ids = id => id === "all" ? db.accounts.map(a => a.id) : [id];

// ---------- ACCOUNT CRUD ----------
app.get("/api/acc", auth, (q, s) => s.json(db.accounts));
app.post("/api/acc", auth, (q, s) => {
  const { name, host, port, version, pw } = q.body || {};
  if (!/^\w{3,16}$/.test(name || "") || !host) return s.status(400).json({ error: "Nama 3-16 huruf/angka/_ & host wajib" });
  db.accounts.push({ id: crypto.randomUUID().slice(0, 8), name, host, port: port || 25565, version: version || "", pw: pw || "", cmds: [], shard: { on: false, target: "", amount: 1, cmd: "/shards pay {target} {amount}" } });
  save(); s.json({ ok: 1 });
});
app.put("/api/acc/:id", auth, (q, s) => {
  const a = db.accounts.find(x => x.id === q.params.id); if (!a) return s.sendStatus(404);
  const b = q.body || {};
  for (const k of ["name", "host", "port", "version", "pw"]) if (b[k] !== undefined) a[k] = b[k];
  if (Array.isArray(b.cmds)) a.cmds = b.cmds.map(c => ({ cmd: String(c.cmd), delay: +c.delay || 2 }));
  if (b.shard) a.shard = { on: !!b.shard.on, target: String(b.shard.target || ""), amount: +b.shard.amount || 1, cmd: String(b.shard.cmd || "/shards pay {target} {amount}") };
  save(); setShard(a.id); s.json({ ok: 1 });
});
app.delete("/api/acc/:id", auth, (q, s) => { stop(q.params.id); db.accounts = db.accounts.filter(x => x.id !== q.params.id); save(); s.json({ ok: 1 }); });

// ---------- REALTIME ----------
const state = () => db.accounts.map(a => {
  const r = rt(a.id), b = r.bot, on = !!(b && b.entity);
  return { ...a, pw: a.pw ? "set" : "", run: r.run, online: on, ping: b?.player?.ping, health: b?.health, slot: b?.quickBarSlot,
    inv: on ? b.inventory.items().map(i => ({ n: i.displayName, c: i.count, s: i.slot })) : [] };
});
setInterval(() => { if (io.engine.clientsCount) io.emit("state", state()); }, 2000);

io.on("connection", sock => {
  sock.emit("state", state());
  const B = id => rt(id).bot?.entity ? rt(id).bot : null;
  const on = (ev, fn) => sock.on(ev, (d, cb) => { try { fn(d || {}, cb); } catch (e) { sock.emit("err", e.message); } });
  on("start", d => ids(d.id).forEach(start));
  on("stop", d => ids(d.id).forEach(stop));
  on("logs", (d, cb) => cb && cb(rt(d.id).logs));
  on("chat", d => B(d.id)?.chat(String(d.text).slice(0, 256)));
  on("ctl", d => { if (["forward", "back", "left", "right", "jump", "sneak", "sprint"].includes(d.key)) B(d.id)?.setControlState(d.key, !!d.on); });
  on("hit", d => { const b = B(d.id); const e = b?.nearestEntity(); if (e) b.attack(e); });
  on("look", d => { const b = B(d.id); if (b) b.look(b.entity.yaw + (+d.y || 0), Math.max(-1.5, Math.min(1.5, b.entity.pitch + (+d.p || 0))), true); });
  on("slot", d => B(d.id)?.setQuickBarSlot(Math.max(0, Math.min(8, +d.n))));
});

db.accounts.forEach(() => {});
server.listen(PORT, "127.0.0.1", () => console.log("FORZA MINI jalan di http://127.0.0.1:" + PORT));
