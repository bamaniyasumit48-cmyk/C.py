"""PS SERVER Pro - full panel on top of your real server. Keep in the same folder as PS.py"""
import importlib.util
from pathlib import Path
from flask import Response, g, jsonify, request

HERE = Path(__file__).parent
for fname in ("PS.py", "ps_real_server.py"):
    f = HERE / fname
    if f.exists() and "def run_container" in f.read_text(encoding="utf-8", errors="ignore"):
        spec = importlib.util.spec_from_file_location("core", f)
        core = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(core)
        break
else:
    raise SystemExit("Put PS.py (the real server, about 47 KB) in this folder")
app = core.app

# ---- limits and real bot usernames ----
USER_LIMIT, TOTAL_LIMIT, MAX_USERS = 5, 10**6, 100   # per person, total, people
ADMIN_LIMIT = 10**6                            # admin (owner): no limit
core.DEFAULT_MAX_BOTS, core.MAX_TOTAL_BOTS = USER_LIMIT, TOTAL_LIMIT
core.NAME_RE = core.re.compile(r"^[A-Za-z0-9_-]{1,32}\Z")
core.image = lambda i: "botimg_" + i.lower()          # Docker images must be lowercase
with core.dbc() as c:
    c.execute("UPDATE users SET max_bots=? WHERE role!='admin'", (USER_LIMIT,))
    c.execute("UPDATE users SET max_bots=? WHERE role='admin'", (ADMIN_LIMIT,))
_reserve = core.reserve_bot


def reserve_bot(u, name):
    if any(n != name and n.lower() == name.lower() for n in core.user_bots(u["id"])):
        return (jsonify(error="This name already exists (only upper/lowercase differs)"), 400), True
    err, new = _reserve(u, name)
    if err and err[1] == 403:
        err = (jsonify(error=f"Limit reached: you can only run {u['max_bots']} bots. "
                             "Delete one before adding a new bot."), 403)
    return err, new


core.reserve_bot = reserve_bot


def owned(fn):
    """login + CSRF + bot ownership check"""
    @core.login_required()
    def wrapper(name):
        return core.owned_bot_or_404(name) or fn(name, core.iname(g.user["id"], name))
    wrapper.__name__ = fn.__name__
    return wrapper


def safe(i, rel):
    base = (core.BASE_DIR / i).resolve()
    p = (base / rel).resolve()
    if base not in p.parents or p.name.lower() in ("dockerfile", ".dockerignore"):
        raise ValueError("This file name is not allowed")
    return p


@app.errorhandler(ValueError)
def bad_value(e):
    return jsonify(error=str(e)), 400


@app.route("/api/pro/<name>/files", methods=["GET", "POST", "PUT", "DELETE"])
@owned
def pro_files(name, i):
    base = core.BASE_DIR / i
    rel = request.args.get("path", "")
    if request.method == "GET" and not rel:
        return jsonify(files=sorted(
            p.relative_to(base).as_posix() + ("/" if p.is_dir() else "")
            for p in base.rglob("*") if p.name != "Dockerfile"))
    p = safe(i, rel)
    with core.bot_lock(i):
        if request.method == "GET":
            if p.stat().st_size > 200_000:
                raise ValueError("File too big to edit")
            return jsonify(text=p.read_bytes().decode("utf-8"))
        if request.method == "DELETE":
            core.shutil.rmtree(p) if p.is_dir() else p.unlink()
        elif request.method == "POST":
            p.mkdir(parents=True, exist_ok=True)
        else:
            data = request.get_data()
            if len(data) > 200_000:
                raise ValueError("Max 200 KB")
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
    return jsonify(ok=True)


@app.route("/api/pro/<name>/<any(kill,rebuild):what>", methods=["POST"], endpoint="pro_power")
@core.login_required()
def pro_power(name, what):
    err = core.owned_bot_or_404(name)
    if err:
        return err
    i = core.iname(g.user["id"], name)
    with core.bot_lock(i):
        if what == "kill":
            ok, out = core.docker("kill", core.cname(i))
        else:
            core.write_dockerfile(core.BASE_DIR / i)
            with core._build_slots:
                ok, out = core.docker("build", "-t", core.image(i), str(core.BASE_DIR / i),
                                      timeout=core.BUILD_TIMEOUT)
            if ok:
                ok, out = core.run_container(i)
    return (jsonify(ok=True) if ok else (jsonify(error=out[-600:]), 500))


@app.route("/api/pro/<name>/stats")
@owned
def pro_stats(name, i):
    ok, out = core.docker("stats", "--no-stream", "--format",
                          "{{.CPUPerc}}|{{.MemPerc}}|{{.MemUsage}}|{{.NetIO}}", core.cname(i))
    base = core.BASE_DIR / i
    kb = sum(p.stat().st_size for p in base.rglob("*") if p.is_file()) // 1024
    v = out.split("|") if ok and out.count("|") == 3 else ["0%", "0%", "-", "-"]
    return jsonify(cpu=v[0], ram=v[1], mem=v[2], net=v[3], disk=f"{kb} KB")


PAGE = r"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PS SERVER</title><style>
:root{--line:#343b78}
body{margin:0 auto;max-width:900px;padding:16px;min-height:100vh;background:radial-gradient(circle at top,#27205c,#0c0f24 60%);color:#eef0ff;font:15px/1.6 "Segoe UI",sans-serif}
h1{font-size:34px;letter-spacing:4px;text-align:center;padding:18px;border-radius:18px;background:linear-gradient(110deg,#6d5dfc,#c34cf0 55%,#22c7e8);box-shadow:0 10px 35px #6d5dfc66}
button,input,textarea{font:inherit;color:#eef0ff;background:#1a1f45;border:1px solid var(--line);border-radius:10px;padding:9px 14px;margin:4px}
button{cursor:pointer;font-weight:600}button:hover{border-color:#8f83ff}button.on{background:linear-gradient(110deg,#6d5dfc,#c34cf0);border:0}
textarea{width:95%;font-family:Consolas,monospace}
.box{background:#161b3ecc;border:1px solid var(--line);border-radius:16px;padding:16px;margin:12px 0;box-shadow:0 8px 24px #0006}
pre{background:#04050d;color:#8dffc4;height:320px;overflow:auto;padding:12px;border-radius:12px;white-space:pre-wrap}
progress{width:100%;height:10px;accent-color:#8f83ff}a{color:#7fdcff;margin-left:8px}
#msg:not(:empty){background:#2b2466;border-left:5px solid #c34cf0;border-radius:10px;padding:10px 14px}
header{display:flex;align-items:center;gap:10px;padding:10px;border-radius:18px;background:linear-gradient(110deg,var(--a),var(--b));box-shadow:0 10px 30px #0007}
header h1{flex:1;margin:0;padding:0;background:none;box-shadow:none;font-size:26px;overflow-wrap:anywhere}
header button{background:#0004;border:0;font-size:22px}
#side{position:fixed;top:0;bottom:0;left:0;width:270px;max-width:85%;overflow:auto;padding:14px;background:#12163a;border-right:1px solid var(--line);transform:translateX(-105%);visibility:hidden;transition:.25s;z-index:9}
#side.open{transform:none;visibility:visible;box-shadow:0 0 0 100vmax #0009}
#nav button,#nav a{display:block;width:100%;text-align:left;margin:6px 0}
#side input,#side select{width:100%;box-sizing:border-box;margin:4px 0}
button.on{background:linear-gradient(110deg,var(--a),var(--b))}
:root{--a:#6d5dfc;--b:#c34cf0}
</style></head><body><header><button onclick="menu()" aria-label="Menu">&#9776;</button><h1 id="brand"></h1></header>
<div id="side"><button onclick="menu()">✕ Close</button><div id="nav" onclick="menu()"></div>
<div class="box"><b>Design badlein</b><input id="bn" maxlength="30" placeholder="Panel name">
<select id="bp"><option value="left">Name on left</option><option value="center">Name in center</option><option value="right">Name on right</option></select>
<select id="th"><option value="#6d5dfc,#c34cf0">Purple</option><option value="#008069,#25a56a">WhatsApp green</option><option value="#0866d6,#0a9fc4">Blue</option><option value="#c92a5b,#e8622c">Sunset</option></select>
<button class="on" onclick="saveLook()">Save design</button></div></div><p id="msg"></p><div id="v"></div><script>
let look={name:"PS SERVER",pos:"center",theme:"#6d5dfc,#c34cf0"};
try{Object.assign(look,JSON.parse(localStorage.getItem("psLook")||"{}"))}catch(e){}
function menu(){document.getElementById("side").classList.toggle("open")}
function applyLook(){const d=document,h=d.getElementById("brand"),[a,b]=look.theme.split(",");h.textContent=look.name;h.style.textAlign=look.pos;d.title=look.name;d.documentElement.style.setProperty("--a",a);d.documentElement.style.setProperty("--b",b);d.getElementById("bn").value=look.name;d.getElementById("bp").value=look.pos;d.getElementById("th").value=look.theme}
function saveLook(){const v=i=>document.getElementById(i).value;look={name:v("bn").trim()||"PS SERVER",pos:v("bp"),theme:v("th")};try{localStorage.setItem("psLook",JSON.stringify(look))}catch(e){}applyLook();menu()}
applyLook();
let C="",bot=null,tab="overview",view="bots",timer,path;
const $=i=>document.getElementById(i),esc=s=>String(s).replace(/[&<>"']/g,c=>"&#"+c.charCodeAt(0)+";");
const B=(t,f,on)=>`<button class="${on?"on":""}" onclick="${f}">${t}</button>`;
const say=t=>$("msg").textContent=t;
async function api(u,method="GET",body,type="application/json"){const r=await fetch(u,{method,headers:{"X-CSRF-Token":C,"Content-Type":type},body});const j=await r.json().catch(()=>({}));if(!r.ok)throw Error(j.error||"HTTP "+r.status);return j}
const J=JSON.stringify,base=()=>"/api/bots/"+bot,pro=()=>"/api/pro/"+bot;
onunhandledrejection=e=>say(e.reason.message);
async function boot(){try{C=(await api("/api/me")).csrf;go("bots")}catch(e){$("nav").innerHTML="";$("v").innerHTML=`<div class="box"><input id="u" placeholder="Username"><input id="p" type="password" placeholder="Password">${B("Login","auth('login')",1)}<br><input id="i" placeholder="Invite code (sign up only)">${B("Sign up","auth('register')")}</div>`}}
async function auth(m){await api("/api/"+m,"POST",J({username:$("u").value,password:$("p").value,invite:$("i").value}));say(m==="login"?"":"Account created, please log in");if(m==="login")boot()}
async function go(v){clearInterval(timer);view=v;bot=null;say("");
 $("nav").innerHTML=[["bots","Bots"],["web","Websites"],["more","More hosting"],["bill","Wallet & Billing"],["me","Profile"]].map(([k,l])=>B(l,`go('${k}')`,k===v)).join("");
 if(v==="bots"){const r=await api("/api/bots"),me=(await api("/api/me")).user;$("v").innerHTML=`<div class="box"><b>Your bots: ${me.bots}/${me.max_bots>=1e6?"∞":me.max_bots}</b><progress max="${me.max_bots}" value="${me.bots}"></progress></div>`+r.bots.map(x=>`<div class="box"><b>${esc(x.name)}</b> ${esc(x.status)} ${B("Manage",`openBot('${x.name}')`)}</div>`).join("")+`<div class="box"><b>Deploy bot</b><br><input id="n" placeholder="Bot username, e.g. My_Cool_Bot" maxlength="32"><input id="f" type="file" accept=".zip"><textarea id="e" placeholder="TOKEN=..."></textarea>${B("Deploy","deploy('bots')",1)}</div>`}
 if(v==="web"){const r=await api("/api/sites");$("v").innerHTML=r.sites.map(x=>`<div class="box"><a href="${esc(x.url)}" target="_blank">${esc(x.name)}</a> ${B("Delete",`delSite('${x.name}')`)}</div>`).join("")+`<div class="box"><input id="n" placeholder="site name"><input id="f" type="file" accept=".zip">${B("Deploy website","deploy('sites')",1)}</div>`}
 if(v==="more")$("v").innerHTML=["Game & Voice","App, Database & Docker","Media & File","Business & Email","VPS / RDP / Dedicated"].map(n=>`<div class="box">${n}: not available yet</div>`).join("");
 if(v==="bill")$("v").innerHTML=`<div class="box">Balance: ₹0. Free plan active.<br>${B("Add Funds / Upgrade","say('Payments are not connected yet')")}</div>`;
 if(v==="me")$("v").innerHTML=`<div class="box"><input id="o" type="password" placeholder="Old password"><input id="nw" type="password" placeholder="New password">${B("Change password","chpw()")}${B("Logout","logout()")}</div>`}
async function deploy(k){const d=new FormData();d.append("name",$("n").value);if(!$("f").files[0])return say("Choose a ZIP file");d.append("file",$("f").files[0]);if($("e")&&$("e").value)d.append("env",$("e").value);say("Deploying...");const r=await fetch(`/api/${k}/deploy`,{method:"POST",headers:{"X-CSRF-Token":C},body:d});const j=await r.json().catch(()=>({}));if(!r.ok){say(j.error||"Deploy failed");alert(j.error||"Deploy failed");return}await go(k==="bots"?"bots":"web");say("Deployed")}
async function delSite(n){if(confirm("Delete "+n+"?")){await api("/api/sites/"+n,"DELETE");go("web")}}
async function chpw(){await api("/api/password","POST",J({old:$("o").value,new:$("nw").value}));say("Password changed")}
async function logout(){await api("/api/logout","POST");C="";boot()}
function openBot(n){bot=n;show("overview")}
async function show(t){clearInterval(timer);tab=t;say("");
 let h=`<h2>${esc(bot)}</h2>`+["start","restart","stop","kill"].map(a=>B(a,`power('${a}')`)).join("")+"<br>"+["overview","console","files","settings"].map(x=>B(x,`show('${x}')`,x===t)).join("");
 if(t==="overview")h+=`<div class="box" id="s">Loading...</div>`;
 if(t==="console")h+=`<pre id="t"></pre><input id="c" placeholder="help, status, clear, start, stop, restart, kill" style="width:90%" onkeydown="if(event.key==='Enter')cmd()">`;
 if(t==="files"){const r=await api(pro()+"/files");window.list=r.files;h+=`<div class="box">${B("New file","newItem()")}${B("New folder","newItem(1)")}<input type="file" onchange="up(this)">${B("Apply changes (rebuild)","power('rebuild')",1)}${r.files.map((f,i)=>`<p>${esc(f)} ${f.endsWith("/")?"":B("Edit",`edit(${i})`)}${B("Delete",`del(${i})`)}</p>`).join("")}</div>`}
 if(t==="settings"){const r=await api(base()+"/env");h+=`<div class="box">Saved keys: ${esc(r.keys.join(", ")||"none")}<p>Saare variables dobara likhein (purane replace honge):</p><textarea id="e" rows="5" placeholder="TOKEN=..."></textarea>${B("Save & restart","saveEnv()",1)}<hr>${B("Reinstall (rebuild)","power('rebuild')")}${B("Delete bot","destroy()")}</div>`}
 $("v").innerHTML=h;
 if(t==="overview"||t==="console"){const f=t==="overview"?stats:logs;f();timer=setInterval(f,4000)}}
async function stats(){const n=bot,r=await api(pro()+"/stats");if($("s")&&n===bot)$("s").innerHTML=`CPU ${esc(r.cpu)}<progress max="100" value="${parseFloat(r.cpu)||0}"></progress>RAM ${esc(r.ram)} (${esc(r.mem)})<progress max="100" value="${parseFloat(r.ram)||0}"></progress>Code size: ${r.disk}<br>Network: ${esc(r.net)}`}
let skip="";
async function logs(){const r=await api(base()+"/logs?tail=200"),t=$("t");if(t){t.textContent=r.logs.replace(skip,"")||"(empty)";t.scrollTop=t.scrollHeight}}
async function cmd(){const c=$("c").value.trim();$("c").value="";if(["start","stop","restart","kill"].includes(c))return power(c);if(c==="clear"){skip=(await api(base()+"/logs?tail=200")).logs;return logs()}if(c==="status"){const r=await api("/api/bots");return say(r.bots.find(x=>x.name===bot).status)}say("Commands: help, status, clear, start, stop, restart, kill")}
async function power(a){say(a+"...");await api((a==="kill"||a==="rebuild"?pro():base())+"/"+a,"POST");say(a+" done")}
const fu=p=>pro()+"/files?path="+encodeURIComponent(p);
async function edit(i){path=list[i];const r=await api(fu(path));$("v").innerHTML=`<h3>${esc(path)}</h3><textarea id="code" rows="20"></textarea><br>${B("Save","saveFile()",1)}${B("Back","show('files')")}`;$("code").value=r.text}
async function saveFile(){await api(fu(path),"PUT",$("code").value,"text/plain");await show("files");say("Saved. Ab 'Apply changes' dabayein")}
async function newItem(dir){const n=prompt("Name");if(n){await api(fu(n),dir?"POST":"PUT",dir?undefined:"","text/plain");show("files")}}
async function up(x){const f=x.files[0];await api(fu(f.name),"PUT",f,"application/octet-stream");show("files")}
async function del(i){if(confirm("Delete "+list[i]+"?")){await api(fu(list[i]),"DELETE");show("files")}}
async function saveEnv(){await api(base()+"/env","POST",$("e").value,"text/plain");show("settings")}
async function destroy(){if(confirm("Delete this bot and its data?")){await api(base()+"?purge_data=true","DELETE");go("bots")}}
boot();
</script></body></html>"""

app.view_functions["dashboard"] = lambda: Response(PAGE, mimetype="text/html")


# ===== dashboard =====
"""PS SERVER Dashboard. Keep PS.py and ps_style.py in the same folder. Run: python ps_dash.py"""
import io, zipfile
import psutil
from flask import Response, g, jsonify, request, send_file

BASE_PAGE = PAGE


@app.route("/api/dash/sys")
@core.login_required()
def dash_sys():
    m, n = psutil.virtual_memory(), psutil.net_io_counters()
    return jsonify(cpu=psutil.cpu_percent(), cores=psutil.cpu_count(),
                   used=round(m.used / 2**30, 1), total=round(m.total / 2**30, 1), ram=m.percent,
                   net=round((n.bytes_sent + n.bytes_recv) / 2**30, 2))


@app.route("/api/dash/zip", methods=["POST"])
@core.login_required()
def dash_zip():
    f = request.files["file"]
    name = "main.py" if f.filename.lower().endswith(".py") else "index.js"
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(name, f.read())
    out.seek(0)
    return send_file(out, mimetype="application/zip")


@app.route("/api/dash/auto/<name>", methods=["POST"])
@core.login_required()
def dash_auto(name):
    err = core.owned_bot_or_404(name)
    if err:
        return err
    mode = "unless-stopped" if request.get_json().get("on") else "no"
    ok, out = core.docker("update", "--restart", mode, core.cname(core.iname(g.user["id"], name)))
    return (jsonify(ok=True) if ok else (jsonify(error=out[-300:]), 500))


CSS = r"""
body{max-width:1200px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}
.cards .box{margin:0;border-color:var(--a)}.cards b{display:block;font-size:26px}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px;align-items:start}
.cols .box input:not([type=checkbox]),.cols select{width:100%;box-sizing:border-box;margin:4px 0}
.cols pre{height:170px;font-size:12px}
.up{color:#4be3a0}.down{color:#ff7b93}
@media(min-width:900px){body{padding-left:286px}#side{transform:none;visibility:visible;width:240px}#side.open{box-shadow:none}
body.nos{padding-left:16px}body.nos #side{transform:translateX(-105%);visibility:hidden}}
"""

JS = r"""
const wide=()=>matchMedia("(min-width:900px)").matches;
menu=()=>wide()?document.body.classList.toggle("nos"):$("side").classList.toggle("open");
function closeMenu(){$("side").classList.remove("open")}
const oldGo=go;
go=async v=>{await oldGo(v);if(v==="bots")dash()};
let bots=[],sel="";
async function dash(){
 $("v").innerHTML=`<input id="q" placeholder="Search bots..." oninput="drawBots()" style="width:60%">${B("&#128276; Alerts","alerts()")}
 <div class="cards"><div class="box">CPU usage<b id="cpu">-</b><progress id="cpup" max="100"></progress></div><div class="box">RAM usage<b id="ram">-</b><progress id="ramp" max="100"></progress></div><div class="box">Network (since PC start)<b id="net">-</b></div><div class="box">Your bots<b id="cnt">-</b><progress id="cntp"></progress></div></div>
 <div class="cols"><div class="box"><h3>&#128640; Deploy new bot</h3><input id="n" maxlength="32" placeholder="Bot username, e.g. My_Cool_Bot"><input id="tk" type="password" placeholder="Bot token">${B("Show / hide token","$('tk').type=$('tk').type==='text'?'password':'text'")}<input id="f" type="file" accept=".zip,.py,.js">${B("Deploy bot &#9889;","ship()",1)}</div>
 <div class="box"><h3>Active bots</h3><div id="bl"></div><b>Logs</b> <span id="ln"></span><pre id="lg">For the bot, "Logs" button to choose</pre></div></div>`;
 await tick();if(view==="bots"&&$("bl")){clearInterval(timer);timer=setInterval(tick,5000)}}
async function tick(){
 const [s,r,m]=await Promise.all([api("/api/dash/sys"),api("/api/bots"),api("/api/me")]);if(!$("bl"))return;
 $("cpu").textContent=s.cpu+"% / "+s.cores+" cores";$("cpup").value=s.cpu;
 $("ram").textContent=s.used+" / "+s.total+" GB";$("ramp").value=s.ram;$("net").textContent=s.net+" GB";
 $("cnt").textContent=m.user.bots+" / "+(m.user.max_bots>=1e6?"∞":m.user.max_bots);$("cntp").max=m.user.max_bots;$("cntp").value=m.user.bots;
 bots=r.bots;sel=bots.some(x=>x.name===sel)?sel:(bots[0]||{}).name||"";drawBots();drawLog()}
function drawBots(){const q=$("q").value.toLowerCase();$("bl").innerHTML=bots.filter(x=>x.name.toLowerCase().includes(q)).map(x=>`<div class="box"><b>&#129302; ${esc(x.name)}</b><br><span class="${x.status.startsWith("Up")?"up":"down"}">&#9679; ${esc(x.status)}</span><br>${B("Manage",`openBot('${x.name}')`,1)}${B("Terminal",`bot='${x.name}';show('console')`)}${B("Logs",`sel='${x.name}';drawLog()`)}${B("Start",`act('${x.name}','start')`)}${B("Restart",`act('${x.name}','restart')`)}${B("Stop",`act('${x.name}','stop')`)}<br>Auto-restart ${B("On",`auto('${x.name}',true)`)}${B("Off",`auto('${x.name}',false)`)}</div>`).join("")||"No bots found"}
async function drawLog(){if(!sel)return;const n=sel,r=await api("/api/bots/"+n+"/logs?tail=40");if($("lg")&&n===sel){$("ln").textContent=n;$("lg").textContent=r.logs||"(empty)"}}
async function act(n,a){say(a+"...");await api("/api/bots/"+n+"/"+a,"POST");say(n+": "+a+" done");tick()}
async function auto(n,on){await api("/api/dash/auto/"+n,"POST",J({on}));say(n+": auto-restart "+(on?"on":"off"))}
function alerts(){const d=bots.filter(x=>!x.status.startsWith("Up"));alert(d.length?"Band bots: "+d.map(x=>x.name).join(", "):"No alerts")}
async function ship(){
 let f=$("f").files[0];const n=$("n").value.trim();if(!n||!f)return say("Bot username and file are both required");
 say("Deploying...");
 if(!f.name.toLowerCase().endsWith(".zip")){const d=new FormData();d.append("file",f);const z=await fetch("/api/dash/zip",{method:"POST",headers:{"X-CSRF-Token":C},body:d});if(!z.ok)return say("Could not pack the files");f=new File([await z.blob()],"bot.zip")}
 const d=new FormData();d.append("name",n);d.append("file",f);if($("tk").value)d.append("env","TOKEN="+$("tk").value.trim());
 const r=await fetch("/api/bots/deploy",{method:"POST",headers:{"X-CSRF-Token":C},body:d}),j=await r.json().catch(()=>({}));
 if(!r.ok){say(j.error||"Deploy failed");return alert(j.error||"Deploy failed")}
 $("tk").value="";sel=n;say("Deployed");tick()}
"""

PAGE = (BASE_PAGE.replace("</style>", CSS + "header h1{font-family:'Segoe UI Black','Arial Black',sans-serif;font-style:italic;letter-spacing:4px;text-shadow:0 2px 0 #2f1c6a,0 0 14px #c34cf0}body{background:#160c38}header{background:linear-gradient(110deg,#2f1c6a,#673de6,#c34cf0)!important;border-radius:6px 28px}.box{background:#24155a!important;border:1px solid #673de6!important;border-top:4px solid #c34cf0!important;border-radius:10px!important}button{border-radius:999px!important}button:hover{background:#673de6!important}input,select{border-radius:10px!important}</style>")
        .replace('onclick="menu()"></div>', 'onclick="closeMenu()"></div>')
        .replace("applyLook();menu()}", "applyLook();closeMenu()}")
        .replace("</script>", JS + "</script>"))
app.view_functions["dashboard"] = lambda: Response(PAGE, mimetype="text/html")

# ===== public home page =====
HOME = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PS SERVER - Bot hosting</title><style>
*{box-sizing:border-box;margin:0}body{font-family:system-ui,"Segoe UI",sans-serif;color:#2f1c6a;background:#f4f5ff;line-height:1.6}
.w{max-width:1040px;margin:auto;padding:0 20px}a{color:inherit;text-decoration:none}
nav{display:flex;justify-content:space-between;align-items:center;padding:18px 0;font-weight:800}
.b{display:inline-block;background:#673de6;color:#fff;border:2px solid #673de6;border-radius:8px;padding:11px 22px;font-weight:700}
.b:hover{background:#5025d1}.b:focus-visible,summary:focus-visible{outline:3px solid #ffb800;outline-offset:2px}
.hero{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:40px;align-items:center;padding:48px 0 64px}
h1{font-size:clamp(34px,6vw,54px);line-height:1.1;margin-bottom:18px}h2{font-size:30px;margin-bottom:20px}
.term{background:#2f1c6a;color:#fff;border-radius:14px;padding:22px;font:14px/2.1 Consolas,monospace}.term b{color:#00d09c}
section{padding:56px 0}.white{background:#fff}
.list{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:8px 40px}
.list div{border-top:3px solid #673de6;padding:16px 0}
ol{padding-left:22px}li{padding:8px 0}
details{background:#fff;border:1px solid #d5dfff;border-radius:8px;padding:14px 18px;margin-bottom:10px}summary{font-weight:700;cursor:pointer}
.ps-name{font-family:"Segoe UI Black","Arial Black",sans-serif;font-style:italic;font-weight:900;letter-spacing:4px;text-shadow:0 2px 0 #2f1c6a,0 0 14px #c34cf0}
footer{background:#2f1c6a;color:#fff;padding:28px 0;text-align:center}
</style></head><body>
<div class="w"><nav><span class="ps-name" style="color:#673de6;text-shadow:none;font-size:24px">PS SERVER</span><a class="b" href="/ps-server">Log in</a></nav>
<div class="hero"><div><h1>Host your bot and control it from your browser</h1>
<p style="margin-bottom:24px">Upload your files, start your bot and manage it from one panel.</p><a class="b" href="/ps-server">Get started</a></div>
<div class="term" aria-label="Example of starting a bot">&gt; upload my_bot.zip<br>&gt; start my_bot<br><b>&#9679; my_bot is running</b></div></div></div>
<section class="white"><div class="w"><h2>What you can do</h2><div class="list">
<div><h3>Manage files</h3><p>View, edit, upload and delete your bot files in the panel.</p></div>
<div><h3>Upload a ZIP</h3><p>Send your whole project in one go.</p></div>
<div><h3>Stop or rebuild</h3><p>Kill a stuck bot or rebuild it with one button.</p></div>
<div><h3>Check usage</h3><p>See live stats for your bot.</p></div></div></div></section>
<section><div class="w"><h2>Start in three steps</h2><ol><li>Create an account.</li><li>Upload your bot files.</li><li>Start the bot and watch it from the panel.</li></ol></div></section>
<section><div class="w"><h2>Questions</h2>
<details><summary>How many bots can I run?</summary><p>Each user account can run up to 5 bots.</p></details>
<details><summary>Where do I log in?</summary><p>Use the Log in button at the top of this page.</p></details></div></section>
<footer class="ps-name">PS SERVER</footer></body></html>"""

@app.before_request
def user_cap():
    if request.path == "/api/register" and request.method == "POST":
        with core.dbc() as c:
            if c.execute("SELECT COUNT(*) FROM users").fetchone()[0] >= MAX_USERS:
                return jsonify(error="The 100 user limit is full"), 403

app.add_url_rule("/ps-server", "ps_server", lambda: Response(PAGE, mimetype="text/html"))
app.add_url_rule("/panel", "panel", lambda: Response(PAGE, mimetype="text/html"))
app.view_functions["dashboard"] = lambda: Response(HOME, mimetype="text/html")

if __name__ == "__main__":
    print("PS SERVER -> http://localhost:%s/ps-server" % core.PORT)
    app.run(host=core.os.environ.get("HOST", "127.0.0.1"), port=core.PORT, threaded=True)
