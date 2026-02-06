// HS256 JWT helpers for Cloudflare Workers/Pages Functions (no deps)
const te = new TextEncoder();
const td = new TextDecoder();

function b64urlEncode(buf){
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for(const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
function b64urlDecode(str){
  str = str.replace(/-/g,'+').replace(/_/g,'/');
  const pad = str.length % 4;
  if(pad) str += "=".repeat(4 - pad);
  const bin = atob(str);
  const bytes = new Uint8Array(bin.length);
  for(let i=0;i<bin.length;i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function hmacSHA256(secret, data){
  const key = await crypto.subtle.importKey(
    "raw", te.encode(secret), { name:"HMAC", hash:"SHA-256" }, false, ["sign","verify"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, te.encode(data));
  return new Uint8Array(sig);
}

export async function signJWT(payload, secret, expSeconds){
  const header = { alg:"HS256", typ:"JWT" };
  const now = Math.floor(Date.now()/1000);
  const body = Object.assign({}, payload, { iat: now, exp: now + expSeconds });

  const head = b64urlEncode(te.encode(JSON.stringify(header)));
  const payl = b64urlEncode(te.encode(JSON.stringify(body)));
  const msg = `${head}.${payl}`;
  const sig = await hmacSHA256(secret, msg);
  return `${msg}.${b64urlEncode(sig)}`;
}

export async function verifyJWT(token, secret){
  if(!token || typeof token !== "string") return { ok:false, error:"Missing token." };
  const parts = token.split(".");
  if(parts.length !== 3) return { ok:false, error:"Invalid token format." };
  const [h,p,s] = parts;
  const msg = `${h}.${p}`;
  const expected = await hmacSHA256(secret, msg);
  const given = b64urlDecode(s);

  if(given.length !== expected.length) return { ok:false, error:"Bad signature." };
  let diff = 0;
  for(let i=0;i<given.length;i++) diff |= (given[i] ^ expected[i]);
  if(diff !== 0) return { ok:false, error:"Bad signature." };

  let payload;
  try{
    payload = JSON.parse(td.decode(b64urlDecode(p)));
  }catch{
    return { ok:false, error:"Bad payload." };
  }

  const now = Math.floor(Date.now()/1000);
  if(payload.exp && now > payload.exp) return { ok:false, error:"Token expired." };
  return { ok:true, payload };
}
