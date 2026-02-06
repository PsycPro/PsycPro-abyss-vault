// PBKDF2 password hashing (no deps)
const te = new TextEncoder();
const td = new TextDecoder();

function b64(buf){
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for(const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
function unb64(s){
  const bin = atob(s);
  const bytes = new Uint8Array(bin.length);
  for(let i=0;i<bin.length;i++) bytes[i]=bin.charCodeAt(i);
  return bytes;
}

export async function hashPassword(password, saltB64=null, iterations=150000){
  const salt = saltB64 ? unb64(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", te.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name:"PBKDF2", salt, iterations, hash:"SHA-256" },
    key,
    256
  );
  const hash = new Uint8Array(bits);
  return { salt: b64(salt), iterations, hash: b64(hash) };
}

export function safeEqualB64(a, b){
  try{
    const ba = unb64(a); const bb = unb64(b);
    if(ba.length !== bb.length) return false;
    let diff = 0;
    for(let i=0;i<ba.length;i++) diff |= (ba[i]^bb[i]);
    return diff === 0;
  }catch{ return false; }
}
