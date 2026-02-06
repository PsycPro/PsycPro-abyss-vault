import { signJWT } from "./jwt.js";
import { hashPassword } from "./crypto.js";

export async function onRequestPost({ request, env }) {
  const body = await request.json().catch(() => null);
  if (!body) return json({ error: "Invalid JSON." }, 400);

  const email = String(body.email || "").trim().toLowerCase();
  const accessId = String(body.accessId || "").trim();
  const password = String(body.password || "");
  const deviceId = String(body.deviceId || "").trim();

  if (!email || !accessId || !password || !deviceId) {
    return json({ error: "Missing email, Access ID, password, or deviceId." }, 400);
  }
  if (password.length < 8) return json({ error: "Password must be at least 8 characters." }, 400);

  if (!env.ABYSS_KV) return json({ error: "Server misconfigured (KV binding missing)." }, 500);
  if (!env.JWT_SECRET) return json({ error: "Server misconfigured (JWT_SECRET missing)." }, 500);

  // 1) Validate Access ID
  const codeKey = `code:${accessId}`;
  const raw = await env.ABYSS_KV.get(codeKey);
  if (!raw) return json({ error: "Invalid Access ID." }, 401);

  let codeRec;
  try { codeRec = JSON.parse(raw); }
  catch { return json({ error: "Access ID record is corrupted." }, 500); }

  const expectedEmail = String(codeRec.email || "*").toLowerCase();

  // If code is pre-bound to an email, enforce it
  if (expectedEmail !== "*" && expectedEmail !== email) {
    return json({ error: "Email does not match this Access ID." }, 403);
  }

  // If already claimed, block registration
  if (codeRec.claimed) {
    return json({ error: "This Access ID was already used." }, 409);
  }

  // 2) Ensure user doesn't exist
  const userKey = `user:${email}`;
  const existing = await env.ABYSS_KV.get(userKey);
  if (existing) return json({ error: "Account already exists. Use Login." }, 409);

  // 3) Hash password + store user record
  const hp = await hashPassword(password);
  const userRec = {
    email,
    salt: hp.salt,
    hash: hp.hash,
    iterations: hp.iterations,
    deviceId,
    createdAt: Date.now()
  };
  await env.ABYSS_KV.put(userKey, JSON.stringify(userRec));

  // 4) Mark Access ID as claimed + bind to email/device
  codeRec.claimed = true;
  codeRec.email = (expectedEmail === "*") ? email : expectedEmail;
  codeRec.deviceId = deviceId;
  codeRec.claimedAt = Date.now();
  await env.ABYSS_KV.put(codeKey, JSON.stringify(codeRec));

  const token = await signJWT({ email, deviceId }, env.JWT_SECRET, 60 * 60 * 24 * 30);
  return json({ token }, 200);
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control":"no-store" },
  });
}
