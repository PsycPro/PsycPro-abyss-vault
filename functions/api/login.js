import { signJWT } from "./jwt.js";
import { hashPassword, safeEqualB64 } from "./crypto.js";

export async function onRequestPost({ request, env }) {
  const body = await request.json().catch(() => null);
  if (!body) return json({ error: "Invalid JSON." }, 400);

  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  const deviceId = String(body.deviceId || "").trim();

  if (!email || !password || !deviceId) {
    return json({ error: "Missing email, password, or deviceId." }, 400);
  }

  if (!env.ABYSS_KV) return json({ error: "Server misconfigured (KV binding missing)." }, 500);
  if (!env.JWT_SECRET) return json({ error: "Server misconfigured (JWT_SECRET missing)." }, 500);

  const userKey = `user:${email}`;
  const raw = await env.ABYSS_KV.get(userKey);
  if (!raw) return json({ error: "Account not found. Use Register." }, 404);

  let user;
  try { user = JSON.parse(raw); }
  catch { return json({ error: "Account record is corrupted." }, 500); }

  const hp = await hashPassword(password, user.salt, user.iterations || 150000);
  if (!safeEqualB64(hp.hash, user.hash)) {
    return json({ error: "Wrong password." }, 401);
  }

  // Device lock: prevent sharing
  if (user.deviceId && user.deviceId !== deviceId) {
    return json({ error: "This account is linked to another device." }, 409);
  }

  // (Optional) if user.deviceId missing, set it
  if (!user.deviceId) {
    user.deviceId = deviceId;
    await env.ABYSS_KV.put(userKey, JSON.stringify(user));
  }

  const token = await signJWT({ email, deviceId }, env.JWT_SECRET, 60 * 60 * 24 * 30);
  return json({ token }, 200);
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control":"no-store" },
  });
}
