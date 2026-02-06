const $ = (id) => document.getElementById(id);

function getDeviceId(){
  let id = localStorage.getItem("abyss_device_id");
  if(!id){
    id = (crypto.randomUUID ? crypto.randomUUID() : (Date.now()+"-"+Math.random())).replace(/\s+/g,'');
    localStorage.setItem("abyss_device_id", id);
  }
  return id;
}
function setToken(t){ localStorage.setItem("abyss_token", t); }
function getToken(){ return localStorage.getItem("abyss_token") || ""; }
function clearToken(){ localStorage.removeItem("abyss_token"); }

async function api(path, opts={}){
  const token = getToken();
  const headers = Object.assign(
    { "Content-Type":"application/json" },
    opts.headers || {}
  );
  if(token) headers["Authorization"] = "Bearer " + token;

  const res = await fetch(path, Object.assign({}, opts, { headers }));
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = { error: text || "Invalid server response." }; }

  if(!res.ok){
    const msg = (data && data.error) ? data.error : ("HTTP " + res.status);
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  return data;
}

function setMsg(text, ok=false){
  const msg = $("msg");
  if(!msg) return;
  msg.textContent = text || "";
  msg.className = "msg " + (ok ? "ok" : "error");
}

// Tabs
function initTabs(){
  const tabLogin = $("tabLogin");
  const tabRegister = $("tabRegister");
  const panelLogin = $("panelLogin");
  const panelRegister = $("panelRegister");
  if(!tabLogin || !tabRegister) return;

  const show = (which) => {
    if(which === "login"){
      tabLogin.classList.add("active");
      tabRegister.classList.remove("active");
      panelLogin.classList.add("show");
      panelRegister.classList.remove("show");
      setMsg("");
    }else{
      tabRegister.classList.add("active");
      tabLogin.classList.remove("active");
      panelRegister.classList.add("show");
      panelLogin.classList.remove("show");
      setMsg("");
    }
  };

  tabLogin.addEventListener("click", ()=>show("login"));
  tabRegister.addEventListener("click", ()=>show("register"));
}

// ACCESS PAGE
async function initAccess(){
  initTabs();
  const deviceId = getDeviceId();

  const loginBtn = $("loginBtn");
  const regBtn = $("regBtn");

  if(loginBtn){
    loginBtn.addEventListener("click", async ()=>{
      try{
        const email = String($("loginEmail").value||"").trim().toLowerCase();
        const password = String($("loginPass").value||"");
        if(!email || !password) return setMsg("Please enter email + password.");

        const data = await api("/api/login", {
          method:"POST",
          body: JSON.stringify({ email, password, deviceId })
        });
        setToken(data.token);
        setMsg("Logged in. Opening the Vault…", true);
        setTimeout(()=>{ window.location.href="vault.html"; }, 400);
      }catch(e){
        setMsg(e.message || "Login failed.");
      }
    });
  }

  if(regBtn){
    regBtn.addEventListener("click", async ()=>{
      try{
        const email = String($("regEmail").value||"").trim().toLowerCase();
        const accessId = String($("regCode").value||"").trim();
        const password = String($("regPass").value||"");
        if(!email || !accessId || !password) return setMsg("Please fill all fields.");
        if(password.length < 8) return setMsg("Password must be at least 8 characters.");

        const data = await api("/api/register", {
          method:"POST",
          body: JSON.stringify({ email, accessId, password, deviceId })
        });
        setToken(data.token);
        setMsg("Account created. Opening the Vault…", true);
        setTimeout(()=>{ window.location.href="vault.html"; }, 400);
      }catch(e){
        setMsg(e.message || "Registration failed.");
      }
    });
  }
}

// VAULT PAGE
async function initVault(){
  const grid = $("grid");
  const status = $("status");
  const deviceId = getDeviceId();

  const token = getToken();
  if(!token){
    window.location.href = "index.html";
    return;
  }

  try{
    const data = await api("/api/vault", {
      method:"POST",
      body: JSON.stringify({ deviceId })
    });

    if(status){ status.className="msg ok"; status.textContent = "Access granted."; }

    if(grid && data && Array.isArray(data.tiles)){
      grid.innerHTML = "";
      data.tiles.forEach(t=>{
        const div = document.createElement("div");
        div.className = "tile";
        div.innerHTML = `<h3>${escapeHtml(t.title)}</h3><p>${escapeHtml(t.text)}</p>`;
        grid.appendChild(div);
      });
    }
  }catch(e){
    if(status){ status.className="msg error"; status.textContent = e.message || "Unauthorized"; }
    clearToken();
    setTimeout(()=>{ window.location.href="index.html"; }, 900);
  }
}

function escapeHtml(str){
  return String(str).replace(/[&<>"']/g, (m)=>({
    "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"
  }[m]));
}

// Boot
if(location.pathname.endsWith("vault.html")){
  initVault();
}else{
  initAccess();
}
