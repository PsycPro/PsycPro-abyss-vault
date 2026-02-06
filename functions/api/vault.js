import { verifyJWT } from "./jwt.js";

const TILES = [
  { title: "The Abyss Process", text: "A full production workflow to recreate the 'Abyss' vibe: structure, pacing, reveals, and camera language." },
  { title: "Prompt Blueprints", text: "Reusable prompt templates for 15s / 30s / 60s formats with hook + tension curve + reveal timing." },
  { title: "Sound & Immersion", text: "Audio layering tips: low-frequency rumble, distant metal creaks, pressure clicks, and breath design." },
  { title: "Shots & Angles", text: "A library of shot types: POV diver, aerial-to-abyss transitions, industrial voids, aquarium glass dread." },
  { title: "Safe Scaling", text: "How to scale output without repeating yourself: seeds, variations, and 'theme packs' system." },
];

export async function onRequestPost({ request, env }) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  const v = await verifyJWT(token, env.JWT_SECRET);
  if (!v.ok) return json({ error: v.error || "Missing token." }, 401);

  const body = await request.json().catch(() => ({}));
  const deviceId = String(body.deviceId || "").trim();
  if (!deviceId) return json({ error: "Missing deviceId." }, 400);

  // Enforce device match (extra layer)
  const payload = v.payload || {};
  if (payload.deviceId && payload.deviceId !== deviceId) {
    return json({ error: "Device mismatch." }, 409);
  }

  return json({ tiles: TILES }, 200);
}

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type":"application/json", "Cache-Control":"no-store" },
  });
}
