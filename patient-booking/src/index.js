// Patient barcode booking — Cloudflare Worker + D1 (free tier ready).
// Security model: no public read of bookings. A patient can only create a
// booking and track/cancel their own with a secret code (stored hashed) +
// their mobile. Clinic endpoints require CLINIC_PASSWORD (Worker secret).

const SYMPTOMS = ["حرارة","كحة","رشح","إسهال","قيء","طفح جلدي","ألم أذن","ضيق نفس","قلة رضاعة","خمول","تشنجات","أخرى"];
const DANGER = new Set(["ضيق نفس","خمول","تشنجات"]);
const VISITS = ["كشف","متابعة","تطعيم","استشارة"];
const STATUSES = ["waiting","called","done","no_show","cancelled"];

const enc = new TextEncoder();
const nowISO = () => new Date().toISOString();

function cairoDate(env, d = new Date()) {
  return new Intl.DateTimeFormat("en-CA", { timeZone: env.TIME_ZONE || "Africa/Cairo",
    year: "numeric", month: "2-digit", day: "2-digit" }).format(d);
}
function cairoMinutes(env, d = new Date()) {
  const p = new Intl.DateTimeFormat("en-GB", { timeZone: env.TIME_ZONE || "Africa/Cairo",
    hour: "2-digit", minute: "2-digit", hour12: false }).formatToParts(d);
  return (+p.find(x => x.type === "hour").value % 24) * 60 + (+p.find(x => x.type === "minute").value);
}
const fmtTime = m => {
  m = ((m % 1440) + 1440) % 1440;
  let h = Math.floor(m / 60), min = m % 60;
  const ap = h >= 12 ? "م" : "ص"; h = h % 12 || 12;
  return `${h}:${String(min).padStart(2, "0")} ${ap}`;
};
async function sha256(s) {
  const b = await crypto.subtle.digest("SHA-256", enc.encode(s));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
}
async function hmac(key, msg) {
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const b = await crypto.subtle.sign("HMAC", k, enc.encode(msg));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
}
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
function makeCode() {
  const abc = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"; // no ambiguous chars
  const buf = new Uint8Array(10); crypto.getRandomValues(buf);
  return [...buf].map(x => abc[x % abc.length]).join("");
}
const clean = (v, max) => typeof v === "string" ? v.trim().slice(0, max) : "";

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), { status, headers: {
    "content-type": "application/json; charset=utf-8", "cache-control": "no-store",
    "x-content-type-options": "nosniff", ...extra } });
}
function html(body) {
  return new Response(body, { headers: { "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store", "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "content-security-policy": "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; img-src 'self' data:; base-uri 'none'; form-action 'self'" } });
}

async function readJson(req) {
  const len = +(req.headers.get("content-length") || 0);
  if (len > 20000) throw new Error("too_large");
  const t = await req.text();
  if (t.length > 20000) throw new Error("too_large");
  return JSON.parse(t || "{}");
}
function sameOrigin(req) {
  const o = req.headers.get("origin");
  if (!o) return true;
  try { return new URL(o).host === new URL(req.url).host; } catch { return false; }
}

// Fixed-window rate limit in D1. Returns true when allowed.
async function rateLimit(env, key, limit, windowSec) {
  const now = Math.floor(Date.now() / 1000);
  const start = now - (now % windowSec);
  const k = await sha256(key + ":" + start);
  await env.DB.prepare(
    "INSERT INTO rate_limits (key, window_start, count) VALUES (?1, ?2, 1) " +
    "ON CONFLICT(key) DO UPDATE SET count = count + 1").bind(k, start).run();
  const row = await env.DB.prepare("SELECT count FROM rate_limits WHERE key = ?1").bind(k).first();
  return row && row.count <= limit;
}

async function getSettings(env) {
  const s = await env.DB.prepare("SELECT * FROM settings WHERE id = 1").first();
  return s || { daily_capacity: 60, avg_minutes: 10, accepting: 1, retention_days: 90 };
}

async function ticket(env, b) {
  const aheadRow = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM bookings WHERE booking_date = ?1 AND queue_number < ?2 AND status IN ('waiting','called')"
  ).bind(b.booking_date, b.queue_number).first();
  const ahead = aheadRow ? aheadRow.n : 0;
  const s = await getSettings(env);
  const start = Math.max(16 * 60, cairoMinutes(env)); // clinic opens 4pm
  return { queue_number: b.queue_number, booking_date: b.booking_date, ahead,
    estimated_time: fmtTime(start + ahead * s.avg_minutes),
    status: b.status, child_name: b.child_name, danger: !!b.danger };
}

async function verifyTurnstile(env, token, ip) {
  if (!env.TURNSTILE_SECRET) return true; // optional until configured
  if (!token) return false;
  const form = new FormData();
  form.append("secret", env.TURNSTILE_SECRET);
  form.append("response", token);
  if (ip) form.append("remoteip", ip);
  const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: form });
  const d = await r.json().catch(() => ({}));
  return !!d.success;
}

// ---------- patient API ----------
async function createBooking(req, env) {
  const ip = req.headers.get("cf-connecting-ip") || "local";
  if (!(await rateLimit(env, "book-ip:" + ip, 10, 3600)))
    return json({ error: "محاولات كتير، استنى شوية وحاول تاني" }, 429);
  let d; try { d = await readJson(req); } catch { return json({ error: "بيانات غير صالحة" }, 400); }
  if (!(await verifyTurnstile(env, clean(d.turnstile, 3000), ip)))
    return json({ error: "فشل التحقق، حدّث الصفحة وحاول تاني" }, 403);

  const child = clean(d.child_name, 80), age = clean(d.child_age, 30),
    gender = clean(d.child_gender, 10), guardian = clean(d.guardian_name, 80),
    mobile = clean(d.mobile, 15).replace(/[\s-]/g, ""),
    visit = VISITS.includes(d.visit_type) ? d.visit_type : "",
    symptoms = Array.isArray(d.symptoms) ? d.symptoms.filter(s => SYMPTOMS.includes(s)).slice(0, 12) : [],
    text = clean(d.symptoms_text, 600), duration = clean(d.duration, 60),
    fever = clean(d.fever_temp, 10), allergies = clean(d.allergies, 200),
    meds = clean(d.current_meds, 300);
  if (!child || !age || !guardian || !visit) return json({ error: "كمّل البيانات الأساسية" }, 400);
  if (!/^01[0125]\d{8}$/.test(mobile)) return json({ error: "رقم الموبايل مش صحيح" }, 400);
  if (!symptoms.length && !text) return json({ error: "اختار عرض واحد على الأقل أو اكتب الأعراض" }, 400);
  if (d.consent !== true) return json({ error: "لازم موافقة ولي الأمر على استخدام البيانات للحجز" }, 400);
  if (!(await rateLimit(env, "book-mobile:" + mobile, 3, 86400)))
    return json({ error: "اتسجل حجوزات كفاية من الرقم ده النهاردة" }, 429);

  const s = await getSettings(env);
  if (!s.accepting) return json({ error: "الحجز مقفول حاليًا، تواصل واتساب مع العيادة" }, 409);
  const date = cairoDate(env);
  const count = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM bookings WHERE booking_date = ?1 AND status != 'cancelled'").bind(date).first();
  if (count.n >= s.daily_capacity) return json({ error: "حجوزات النهاردة اكتملت" }, 409);

  const danger = symptoms.some(x => DANGER.has(x)) ? 1 : 0;
  const code = makeCode(), codeHash = await sha256(code), id = crypto.randomUUID(), ts = nowISO();
  // Atomic queue number: computed inside the INSERT, UNIQUE(date,queue) guards races.
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      await env.DB.prepare(
        `INSERT INTO bookings (id, booking_date, queue_number, child_name, child_age, child_gender,
           guardian_name, mobile, visit_type, symptoms, symptoms_text, duration, fever_temp,
           allergies, current_meds, danger, consent_at, code_hash, status, created_at, updated_at)
         SELECT ?1, ?2, COALESCE(MAX(queue_number),0)+1, ?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,'waiting',?18,?18
         FROM bookings WHERE booking_date = ?2`
      ).bind(id, date, child, age, gender, guardian, mobile, visit, JSON.stringify(symptoms),
        text, duration, fever, allergies, meds, danger, ts, codeHash, ts).run();
      break;
    } catch (e) {
      if (attempt === 2) return json({ error: "حصلت مشكلة، حاول تاني" }, 500);
    }
  }
  const b = await env.DB.prepare("SELECT * FROM bookings WHERE id = ?1").bind(id).first();
  return json({ ok: true, code, ticket: await ticket(env, b) }, 201);
}

async function findOwn(req, env) {
  const ip = req.headers.get("cf-connecting-ip") || "local";
  if (!(await rateLimit(env, "track-ip:" + ip, 30, 3600))) return { err: json({ error: "محاولات كتير" }, 429) };
  let d; try { d = await readJson(req); } catch { return { err: json({ error: "بيانات غير صالحة" }, 400) }; }
  const code = clean(d.code, 20).toUpperCase(), mobile = clean(d.mobile, 15).replace(/[\s-]/g, "");
  if (!code || !mobile) return { err: json({ error: "ادخل كود المتابعة ورقم الموبايل" }, 400) };
  const b = await env.DB.prepare("SELECT * FROM bookings WHERE code_hash = ?1 AND mobile = ?2")
    .bind(await sha256(code), mobile).first();
  if (!b) return { err: json({ error: "الكود أو الرقم مش صحيح" }, 404) };
  return { b };
}

// ---------- clinic API ----------
async function sessionToken(env) {
  const exp = Math.floor(Date.now() / 1000) + 12 * 3600;
  const sig = await hmac(env.SESSION_SECRET || env.CLINIC_PASSWORD, "clinic:" + exp);
  return exp + "." + sig;
}
async function isClinic(req, env) {
  if (!env.CLINIC_PASSWORD) return false;
  const cookie = req.headers.get("cookie") || "";
  const m = cookie.match(/(?:^|;\s*)clinic_session=([^;]+)/);
  if (!m) return false;
  const [exp, sig] = decodeURIComponent(m[1]).split(".");
  if (!exp || +exp < Math.floor(Date.now() / 1000)) return false;
  const expect = await hmac(env.SESSION_SECRET || env.CLINIC_PASSWORD, "clinic:" + exp);
  return timingSafeEqual(sig || "", expect);
}
async function clinicLogin(req, env) {
  if (!env.CLINIC_PASSWORD) return json({ error: "كلمة سر العيادة لسه ما اتظبطتش على السيرفر" }, 503);
  const ip = req.headers.get("cf-connecting-ip") || "local";
  if (!(await rateLimit(env, "login-ip:" + ip, 10, 900))) return json({ error: "محاولات كتير" }, 429);
  let d; try { d = await readJson(req); } catch { return json({ error: "بيانات غير صالحة" }, 400); }
  const given = await sha256(String(d.password || "")), real = await sha256(env.CLINIC_PASSWORD);
  if (!timingSafeEqual(given, real)) return json({ error: "كلمة السر غلط" }, 401);
  const tok = await sessionToken(env);
  return json({ ok: true }, 200, { "set-cookie":
    `clinic_session=${encodeURIComponent(tok)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=43200` });
}
async function audit(env, bookingId, action, detail = "") {
  await env.DB.prepare("INSERT INTO audit_log (booking_id, action, detail, created_at) VALUES (?1,?2,?3,?4)")
    .bind(bookingId, action, detail, nowISO()).run();
}
async function clinicBookings(req, env) {
  const url = new URL(req.url);
  const date = /^\d{4}-\d{2}-\d{2}$/.test(url.searchParams.get("date") || "")
    ? url.searchParams.get("date") : cairoDate(env);
  const { results } = await env.DB.prepare(
    "SELECT id, booking_date, queue_number, child_name, child_age, child_gender, guardian_name, mobile, visit_type, symptoms, symptoms_text, duration, fever_temp, allergies, current_meds, danger, status, created_at FROM bookings WHERE booking_date = ?1 ORDER BY queue_number")
    .bind(date).all();
  return json({ date, settings: await getSettings(env),
    bookings: results.map(b => ({ ...b, symptoms: JSON.parse(b.symptoms || "[]"), danger: !!b.danger })) });
}
async function clinicAction(req, env, action) {
  let d; try { d = await readJson(req); } catch { return json({ error: "بيانات غير صالحة" }, 400); }
  const date = cairoDate(env), ts = nowISO();
  if (action === "status") {
    if (!STATUSES.includes(d.status)) return json({ error: "حالة غير صالحة" }, 400);
    const r = await env.DB.prepare("UPDATE bookings SET status = ?1, updated_at = ?2 WHERE id = ?3")
      .bind(d.status, ts, clean(d.id, 60)).run();
    if (!r.meta || !r.meta.changes) return json({ error: "الحجز مش موجود" }, 404);
    await audit(env, d.id, "status", d.status);
    return json({ ok: true });
  }
  if (action === "call-next") {
    await env.DB.prepare("UPDATE bookings SET status = 'done', updated_at = ?1 WHERE booking_date = ?2 AND status = 'called'")
      .bind(ts, date).run();
    const next = await env.DB.prepare(
      "SELECT id, queue_number, child_name FROM bookings WHERE booking_date = ?1 AND status = 'waiting' ORDER BY queue_number LIMIT 1")
      .bind(date).first();
    if (!next) return json({ ok: true, called: null });
    await env.DB.prepare("UPDATE bookings SET status = 'called', updated_at = ?1 WHERE id = ?2").bind(ts, next.id).run();
    await audit(env, next.id, "called", String(next.queue_number));
    return json({ ok: true, called: next });
  }
  if (action === "settings") {
    const cap = Math.min(500, Math.max(1, parseInt(d.daily_capacity) || 60));
    const avg = Math.min(120, Math.max(1, parseInt(d.avg_minutes) || 10));
    const accepting = d.accepting ? 1 : 0;
    const retention = Math.min(3650, Math.max(1, parseInt(d.retention_days) || 90));
    await env.DB.prepare("UPDATE settings SET daily_capacity = ?1, avg_minutes = ?2, accepting = ?3, retention_days = ?4 WHERE id = 1")
      .bind(cap, avg, accepting, retention).run();
    await audit(env, null, "settings", JSON.stringify({ cap, avg, accepting, retention }));
    return json({ ok: true, settings: await getSettings(env) });
  }
  if (action === "clear-today") {
    const r = await env.DB.prepare(
      "UPDATE bookings SET status = 'cancelled', updated_at = ?1 WHERE booking_date = ?2 AND status IN ('waiting','called')")
      .bind(ts, date).run();
    await audit(env, null, "clear-today", String(r.meta ? r.meta.changes : 0));
    return json({ ok: true, cleared: r.meta ? r.meta.changes : 0 });
  }
  if (action === "purge-old") {
    const s = await getSettings(env);
    const cutoff = cairoDate(env, new Date(Date.now() - s.retention_days * 86400000));
    const r = await env.DB.prepare(
      "UPDATE bookings SET symptoms = '[]', symptoms_text = '', allergies = '', current_meds = '' WHERE booking_date < ?1 AND symptoms_text != ''")
      .bind(cutoff).run();
    await audit(env, null, "purge-old", cutoff);
    return json({ ok: true, purged: r.meta ? r.meta.changes : 0, cutoff });
  }
  return json({ error: "إجراء غير معروف" }, 400);
}

// ---------- pages ----------
const esc = s => String(s || "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const CSS = `*{box-sizing:border-box}body{margin:0;font-family:system-ui,'Segoe UI',Tahoma,Arial,sans-serif;background:#f3faf8;color:#0f2b2d}
.wrap{max-width:560px;margin:0 auto;padding:16px}header{background:#0b6e63;color:#fff;border-radius:18px;padding:18px;text-align:center}
.logo{display:inline-flex;width:52px;height:52px;border-radius:14px;background:#fff;color:#0b6e63;font-size:30px;font-weight:800;align-items:center;justify-content:center}
h1{font-size:21px;margin:10px 0 4px}header p{margin:2px 0;opacity:.92;font-size:14px}
.card{background:#fff;border:1px solid #d6e8e3;border-radius:18px;padding:16px;margin-top:14px}
label{display:block;font-weight:700;margin:12px 0 6px;font-size:15px}
input,select,textarea{width:100%;padding:12px;border:1.5px solid #bcd8d1;border-radius:12px;font-size:16px;font-family:inherit;background:#fff}
.chips{display:flex;flex-wrap:wrap;gap:8px}.chip{border:1.5px solid #0b6e63;color:#07564d;background:#e7f4f0;border-radius:999px;padding:8px 14px;font-size:15px;cursor:pointer}
.chip.on{background:#0b6e63;color:#fff}.chip.danger-chip{border-color:#c62828;color:#c62828;background:#fdecea}.chip.danger-chip.on{background:#c62828;color:#fff}
button.main{width:100%;background:#0b6e63;color:#fff;border:0;border-radius:14px;padding:15px;font-size:18px;font-weight:800;margin-top:16px;cursor:pointer}
button.ghost{background:#fff;color:#07564d;border:1.5px solid #0b6e63;border-radius:12px;padding:10px 14px;font-weight:700;cursor:pointer}
.warn{background:#fdecea;border:1.5px solid #c62828;color:#7f1414;border-radius:14px;padding:12px;margin-top:12px;font-weight:700;line-height:1.7}
.err{background:#fdecea;color:#7f1414;border-radius:12px;padding:12px;margin-top:12px;font-weight:700;display:none}
.ticket{text-align:center}.qnum{font-size:64px;font-weight:900;color:#0b6e63;line-height:1.1}
.code{font-size:26px;font-weight:900;letter-spacing:3px;background:#e7f4f0;border-radius:12px;padding:10px;direction:ltr}
.small{font-size:13px;color:#4d6b6c;line-height:1.8}.consent{display:flex;gap:10px;align-items:flex-start;margin-top:14px;font-size:14px;line-height:1.7}
.consent input{width:22px;height:22px;flex:none;margin-top:2px}
.tabs{display:flex;gap:8px;margin-top:14px}.tabs button{flex:1}
.bk{border:1.5px solid #d6e8e3;border-radius:14px;padding:12px;margin-top:10px}.bk.danger{border-color:#c62828;background:#fff7f7}
.bk h3{margin:0 0 4px;font-size:17px}.badge{display:inline-block;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:800;background:#e7f4f0;color:#07564d}
.badge.called{background:#fff3cd;color:#7a5b00}.badge.done{background:#e2e3e5;color:#555}.badge.cancelled,.badge.no_show{background:#fdecea;color:#7f1414}
.row{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}.row button{flex:1;padding:9px;border-radius:10px;border:1.5px solid #0b6e63;background:#fff;color:#07564d;font-weight:700;cursor:pointer}
a{color:#0b6e63;font-weight:700}`;

function patientPage(env) {
  const name = esc(env.CLINIC_NAME || "عيادة د. محمد نور"), details = esc(env.CLINIC_DETAILS || "");
  const wa = esc(env.CLINIC_WHATSAPP || "01122255229");
  const siteKey = env.TURNSTILE_SITE_KEY ? esc(env.TURNSTILE_SITE_KEY) : "";
  const chips = SYMPTOMS.map(s =>
    `<button type="button" class="chip${DANGER.has(s) ? " danger-chip" : ""}" data-s="${s}">${s}</button>`).join("");
  return `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>حجز — ${name}</title><style>${CSS}</style>
${siteKey ? '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>' : ""}</head><body>
<div class="wrap"><header><div class="logo">ن</div><h1>${name}</h1><p>${details}</p><p>احجز دور طفلك وخد رقمك فورًا</p></header>
<div class="tabs"><button class="ghost" id="tabBook">حجز جديد</button><button class="ghost" id="tabTrack">متابعة حجزي</button></div>

<form class="card" id="bookForm">
<label>اسم الطفل</label><input id="child" required maxlength="80" autocomplete="off">
<label>العمر</label><input id="age" required maxlength="30" placeholder="مثال: سنتين ونص / 8 شهور">
<label>النوع</label><select id="gender"><option value="">—</option><option>ولد</option><option>بنت</option></select>
<label>اسم ولي الأمر</label><input id="guardian" required maxlength="80">
<label>رقم موبايل ولي الأمر</label><input id="mobile" required inputmode="tel" dir="ltr" placeholder="01xxxxxxxxx" maxlength="11">
<label>نوع الزيارة</label><select id="visit">${VISITS.map(v => `<option>${v}</option>`).join("")}</select>
<label>الأعراض الموجودة</label><div class="chips" id="chips">${chips}</div>
<div class="warn" id="dangerWarn" style="display:none">⚠️ العرض ده ممكن يكون خطير. لو الحالة شديدة روح أقرب مستشفى فورًا أو اتصل بالإسعاف 123، وما تستناش الدور.</div>
<label>تفاصيل الأعراض</label><textarea id="stext" rows="3" maxlength="600" placeholder="اكتب اللي ملاحظه على طفلك"></textarea>
<label>الأعراض من امتى؟</label><input id="duration" maxlength="60" placeholder="مثال: من امبارح">
<label>الحرارة لو قستها</label><input id="fever" maxlength="10" inputmode="decimal" placeholder="مثال: 38.5">
<label>حساسية معروفة</label><input id="allergies" maxlength="200" placeholder="أدوية أو أكل">
<label>أدوية بياخدها حاليًا</label><input id="meds" maxlength="300">
<label class="consent"><input type="checkbox" id="consent"><span>أنا ولي أمر الطفل، وموافق على استخدام البيانات دي لحجز الدور ومتابعته في العيادة فقط.</span></label>
${siteKey ? `<div class="cf-turnstile" data-sitekey="${siteKey}" style="margin-top:12px"></div>` : ""}
<div class="err" id="err"></div>
<button class="main" type="submit">احجز وخد رقم الدور</button>
<p class="small">بياناتك مش بتظهر لأي حد غير العيادة. للاستفسار واتساب: <a href="https://wa.me/2${wa}">${wa}</a></p>
</form>

<div class="card ticket" id="ticket" style="display:none"></div>

<form class="card" id="trackForm" style="display:none">
<label>كود المتابعة</label><input id="tcode" dir="ltr" maxlength="20" style="text-transform:uppercase">
<label>رقم الموبايل</label><input id="tmobile" dir="ltr" inputmode="tel" maxlength="11">
<div class="err" id="terr"></div>
<button class="main" type="submit">شوف دوري</button>
<div id="tresult"></div>
</form></div>
<script>
const $=id=>document.getElementById(id),sel=new Set(),DANGER=${JSON.stringify([...DANGER])};
document.querySelectorAll('#chips .chip').forEach(c=>c.onclick=()=>{const s=c.dataset.s;
 sel.has(s)?sel.delete(s):sel.add(s);c.classList.toggle('on');
 $('dangerWarn').style.display=[...sel].some(x=>DANGER.includes(x))?'block':'none';});
function showErr(id,m){const e=$(id);e.textContent=m;e.style.display='block';}
function ticketHtml(t,code){return '<p>رقم دور طفلك</p><div class="qnum">'+t.queue_number+'</div>'+
 '<p>قدّامه <b>'+t.ahead+'</b> — دخول متوقع حوالي <b>'+t.estimated_time+'</b></p>'+
 (t.danger?'<div class="warn">⚠️ لو الحالة ساءت روح أقرب مستشفى فورًا أو اتصل 123</div>':'')+
 (code?'<p>كود المتابعة — صوّره واحتفظ بيه</p><div class="code">'+code+'</div>':'')+
 '<p class="small">الحالة: '+({waiting:'في الانتظار',called:'دورك دلوقتي — ادخل',done:'تم الكشف',no_show:'لم يحضر',cancelled:'ملغي'}[t.status]||t.status)+'</p>';}
$('bookForm').onsubmit=async e=>{e.preventDefault();$('err').style.display='none';
 const body={child_name:$('child').value,child_age:$('age').value,child_gender:$('gender').value,
 guardian_name:$('guardian').value,mobile:$('mobile').value,visit_type:$('visit').value,
 symptoms:[...sel],symptoms_text:$('stext').value,duration:$('duration').value,fever_temp:$('fever').value,
 allergies:$('allergies').value,current_meds:$('meds').value,consent:$('consent').checked,
 turnstile:(document.querySelector('[name=cf-turnstile-response]')||{}).value||''};
 const r=await fetch('/api/bookings',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
 const d=await r.json().catch(()=>({}));
 if(!r.ok)return showErr('err',d.error||'حصلت مشكلة');
 $('bookForm').style.display='none';$('ticket').style.display='block';
 $('ticket').innerHTML=ticketHtml(d.ticket,d.code);window.scrollTo(0,0);};
$('tabBook').onclick=()=>{$('bookForm').style.display='block';$('trackForm').style.display='none';};
$('tabTrack').onclick=()=>{$('bookForm').style.display='none';$('ticket').style.display='none';$('trackForm').style.display='block';};
$('trackForm').onsubmit=async e=>{e.preventDefault();$('terr').style.display='none';
 const r=await fetch('/api/track',{method:'POST',headers:{'content-type':'application/json'},
 body:JSON.stringify({code:$('tcode').value,mobile:$('tmobile').value})});
 const d=await r.json().catch(()=>({}));
 if(!r.ok)return showErr('terr',d.error||'حصلت مشكلة');
 $('tresult').innerHTML='<div class="ticket">'+ticketHtml(d.ticket,'')+'</div>'+
 (d.ticket.status==='waiting'?'<button class="ghost" id="cancelBtn" style="width:100%;margin-top:10px">إلغاء الحجز</button>':'');
 const cb=$('cancelBtn');if(cb)cb.onclick=async()=>{if(!confirm('تلغي الحجز؟'))return;
  await fetch('/api/cancel',{method:'POST',headers:{'content-type':'application/json'},
  body:JSON.stringify({code:$('tcode').value,mobile:$('tmobile').value})});
  $('tresult').innerHTML='<p class="small">اتلغى الحجز.</p>';};};
</script></body></html>`;
}

function clinicPage(env) {
  const name = esc(env.CLINIC_NAME || "عيادة د. محمد نور");
  return `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>شاشة العيادة — ${name}</title><style>${CSS}</style></head><body>
<div class="wrap" style="max-width:720px"><header><div class="logo">ن</div><h1>شاشة العيادة</h1><p>${name}</p></header>
<form class="card" id="loginForm"><label>كلمة سر العيادة</label>
<input id="pw" type="password" autocomplete="current-password">
<div class="err" id="lerr"></div><button class="main" type="submit">دخول</button></form>
<div id="board" style="display:none">
<div class="card"><div class="row">
<button id="callNext" style="background:#0b6e63;color:#fff">📣 نداء اللي بعده</button>
<button id="refresh">تحديث</button><button id="soundBtn">🔔 فعّل صوت التنبيه</button><button id="clearToday">مسح دور النهاردة</button></div>
<p class="small" id="summary"></p></div>
<div id="list"></div>
<div class="card"><h3 style="margin-top:0">الإعدادات</h3>
<label>السعة اليومية</label><input id="cap" type="number" min="1" max="500">
<label>متوسط الكشف (دقائق)</label><input id="avg" type="number" min="1" max="120">
<label>الاحتفاظ بالأعراض (أيام)</label><input id="ret" type="number" min="1" max="3650">
<label class="consent"><input type="checkbox" id="accepting"><span>الحجز مفتوح</span></label>
<button class="main" id="saveSettings">حفظ الإعدادات</button>
<button class="ghost" id="purge" style="width:100%;margin-top:10px">حذف أعراض الحجوزات القديمة</button></div>
</div></div>
<script>
const $=id=>document.getElementById(id);
const ST={waiting:'في الانتظار',called:'دخل / بيتنادى',done:'تم الكشف',no_show:'لم يحضر',cancelled:'ملغي'};
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let knownIds=null,audioCtx=null;const baseTitle=document.title;
function beep(){try{audioCtx=audioCtx||new (window.AudioContext||window.webkitAudioContext)();
 if(audioCtx.state==='suspended')audioCtx.resume();
 [0,0.35,0.7].forEach(t=>{const o=audioCtx.createOscillator(),g=audioCtx.createGain();
  o.frequency.value=880;o.connect(g);g.connect(audioCtx.destination);
  const st=audioCtx.currentTime+t;g.gain.setValueAtTime(0.25,st);
  g.gain.exponentialRampToValueAtTime(0.001,st+0.3);o.start(st);o.stop(st+0.32);});
 if(navigator.vibrate)navigator.vibrate([200,100,200]);
 document.title='🔔 حجز جديد — '+baseTitle;
 setTimeout(()=>document.title=baseTitle,15000);}catch(e){}}
async function api(path,body){const r=await fetch(path,body?{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)}:{});
 const d=await r.json().catch(()=>({}));if(!r.ok)throw new Error(d.error||'مشكلة');return d;}
async function load(){try{const d=await api('/api/clinic/bookings');
 $('loginForm').style.display='none';$('board').style.display='block';
 $('cap').value=d.settings.daily_capacity;$('avg').value=d.settings.avg_minutes;
 $('ret').value=d.settings.retention_days;$('accepting').checked=!!d.settings.accepting;
 const ids=new Set(d.bookings.map(b=>b.id));
 if(knownIds&&d.bookings.some(b=>!knownIds.has(b.id)&&b.status==='waiting'))beep();
 knownIds=ids;
 const waiting=d.bookings.filter(b=>b.status==='waiting').length;
 $('summary').textContent='تاريخ '+d.date+' — إجمالي '+d.bookings.length+' حجز، في الانتظار '+waiting;
 $('list').innerHTML=d.bookings.map(b=>'<div class="bk'+(b.danger?' danger':'')+'">'+
  '<h3>'+b.queue_number+'. '+esc(b.child_name)+' <span class="badge '+b.status+'">'+ST[b.status]+'</span>'+
  (b.danger?' <span class="badge cancelled">⚠️ علامة خطر</span>':'')+'</h3>'+
  '<div class="small">'+esc(b.child_age)+' '+esc(b.child_gender)+' — '+esc(b.visit_type)+'<br>'+
  'ولي الأمر: '+esc(b.guardian_name)+' — <a href="https://wa.me/2'+esc(b.mobile)+'">'+esc(b.mobile)+'</a><br>'+
  'الأعراض: '+esc(b.symptoms.join('، '))+(b.symptoms_text?' — '+esc(b.symptoms_text):'')+'<br>'+
  (b.duration?'من: '+esc(b.duration)+' ':'')+(b.fever_temp?'حرارة: '+esc(b.fever_temp)+' ':'')+
  (b.allergies?'<br>حساسية: '+esc(b.allergies):'')+(b.current_meds?'<br>أدوية: '+esc(b.current_meds):'')+'</div>'+
  '<div class="row">'+['called','done','no_show','cancelled'].map(s=>
   '<button data-id="'+b.id+'" data-st="'+s+'">'+ST[s]+'</button>').join('')+'</div></div>').join('')
  ||'<div class="card">مفيش حجوزات النهاردة.</div>';
 document.querySelectorAll('[data-st]').forEach(btn=>btn.onclick=async()=>{
  await api('/api/clinic/status',{id:btn.dataset.id,status:btn.dataset.st});load();});
 }catch(e){/* stay on login */}}
$('loginForm').onsubmit=async e=>{e.preventDefault();
 try{await api('/api/clinic/login',{password:$('pw').value});load();}
 catch(err){const el=$('lerr');el.textContent=err.message;el.style.display='block';}};
$('refresh').onclick=load;
$('soundBtn').onclick=()=>{beep();$('soundBtn').textContent='🔔 صوت التنبيه شغال';};
$('callNext').onclick=async()=>{const d=await api('/api/clinic/call-next',{});
 if(d.called)alert('اللي بعده: رقم '+d.called.queue_number+' — '+d.called.child_name);load();};
$('clearToday').onclick=async()=>{if(confirm('مسح دور النهاردة كله؟')){await api('/api/clinic/clear-today',{});load();}};
$('saveSettings').onclick=async()=>{await api('/api/clinic/settings',{daily_capacity:+$('cap').value,
 avg_minutes:+$('avg').value,retention_days:+$('ret').value,accepting:$('accepting').checked});alert('اتحفظت');load();};
$('purge').onclick=async()=>{if(confirm('حذف أعراض الحجوزات الأقدم من مدة الاحتفاظ؟')){
 const d=await api('/api/clinic/purge-old',{});alert('اتحذفت أعراض '+d.purged+' حجز');}};
load();setInterval(()=>{if($('board').style.display!=='none')load();},15000);
</script></body></html>`;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url), path = url.pathname;
    try {
      if (req.method === "GET" && path === "/") return html(patientPage(env));
      if (req.method === "GET" && path === "/clinic") return html(clinicPage(env));
      if (req.method === "GET" && path === "/health") return json({ ok: true });
      if (req.method === "GET" && path === "/api/clinic/bookings") {
        if (!(await isClinic(req, env))) return json({ error: "لازم تسجيل دخول العيادة" }, 401);
        return clinicBookings(req, env);
      }
      if (req.method !== "POST") return json({ error: "غير موجود" }, 404);
      if (!sameOrigin(req)) return json({ error: "طلب مرفوض" }, 403);
      if (path === "/api/bookings") return createBooking(req, env);
      if (path === "/api/track") {
        const { b, err } = await findOwn(req, env);
        return err || json({ ok: true, ticket: await ticket(env, b) });
      }
      if (path === "/api/cancel") {
        const { b, err } = await findOwn(req, env);
        if (err) return err;
        if (b.status !== "waiting") return json({ error: "الحجز ده ما ينفعش يتلغي دلوقتي" }, 409);
        await env.DB.prepare("UPDATE bookings SET status = 'cancelled', updated_at = ?1 WHERE id = ?2")
          .bind(nowISO(), b.id).run();
        await audit(env, b.id, "patient-cancel", "");
        return json({ ok: true });
      }
      if (path === "/api/clinic/login") return clinicLogin(req, env);
      if (path === "/api/clinic/logout")
        return json({ ok: true }, 200, { "set-cookie": "clinic_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0" });
      if (path.startsWith("/api/clinic/")) {
        if (!(await isClinic(req, env))) return json({ error: "لازم تسجيل دخول العيادة" }, 401);
        const action = path.replace("/api/clinic/", "");
        return clinicAction(req, env, action);
      }
      return json({ error: "غير موجود" }, 404);
    } catch (e) {
      return json({ error: "حصلت مشكلة في السيرفر" }, 500);
    }
  }
};
