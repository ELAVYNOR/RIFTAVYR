# Modified by RIFTAVYR contributors from the upstream Apache-2.0 source named in NOTICE.
"""Built-in viewer page used when the prebuilt SPA bundle is not present.

Zero build step. It talks only to the viewer's existing /api/* endpoints and
renders every value with textContent, so scan data can never become markup.
"""
from __future__ import annotations

FALLBACK_INDEX_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>RIFTAVYR Agent Viewer</title>
<style>
:root{--bg:#0f1419;--fg:#e6e6e6;--mut:#8b98a5;--card:#18202a;--bd:#2a3644;--ok:#3fb950;--warn:#d29922;--bad:#f85149}
@media (prefers-color-scheme: light){:root{--bg:#f6f8fa;--fg:#1f2328;--mut:#656d76;--card:#fff;--bd:#d0d7de}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif}
header{padding:16px 20px;border-bottom:1px solid var(--bd);display:flex;gap:12px;align-items:baseline;flex-wrap:wrap}
h1{font-size:18px;margin:0}main{padding:16px 20px;max-width:1100px;margin:auto}
.card{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:14px;margin-bottom:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.k{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.04em}.v{font-size:20px;font-weight:600}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--bd);vertical-align:top}
.sev{font-weight:600}.critical,.high{color:var(--bad)}.medium{color:var(--warn)}.low,.info{color:var(--ok)}
pre{white-space:pre-wrap;word-break:break-word;margin:0;max-height:480px;overflow:auto}
.pill{border:1px solid var(--bd);border-radius:99px;padding:1px 10px;font-size:12px}
.note{color:var(--mut)}
.tool{border:1px solid var(--bd);border-radius:8px;padding:10px;margin-bottom:8px}
.tool-head{display:flex;gap:8px;align-items:center;cursor:pointer}
.tool-tag{font-size:11px;text-transform:uppercase;letter-spacing:.04em;padding:1px 8px;border-radius:99px;border:1px solid var(--bd)}
.tool-name{font-weight:600}.tool-agent{color:var(--mut);font-size:12px;margin-left:auto}
.status-running{color:var(--warn)}.status-completed{color:var(--ok)}.status-error,.status-failed{color:var(--bad)}
.tool-body{display:none;margin-top:8px}.tool-body.open{display:block}
.tool-line{font-size:12.5px;color:var(--mut);margin:2px 0}
</style></head><body>
<header><h1>RIFTAVYR Agent Viewer</h1><span id="target" class="note"></span><span id="status" class="pill">loading</span></header>
<main>
<div class="card"><div class="grid" id="stats"></div></div>
<div class="card"><h2 style="margin-top:0;font-size:15px">Findings</h2>
<table><thead><tr><th>Severity</th><th>Title</th><th>Endpoint</th></tr></thead><tbody id="vulns"></tbody></table>
<p id="novulns" class="note" hidden>No findings recorded yet.</p></div>
<div class="card"><h2 style="margin-top:0;font-size:15px">Agent Activity</h2>
<div id="activity"></div>
<p id="noactivity" class="note" hidden>No tool activity recorded yet.</p></div>
<div class="card"><h2 style="margin-top:0;font-size:15px">Report</h2><pre id="report" class="note">Report not written yet.</pre></div>
<p class="note" id="err" hidden></p>
</main>
<script>
(function(){
  var DONE=false, SEV=["critical","high","medium","low","info"];
  var SCAN_TOOLS={scanner_run_tool:1,list_scanner_tools:1,nuclei:1,sqlmap:1,nmap:1,ffuf:1,httpx:1,katana:1,subfinder:1,naabu:1,arjun:1,dirsearch:1,whatweb:1,"testssl.sh":1,assetfinder:1,amass:1,bbot:1,findomain:1,gau:1,waybackurls:1,feroxbuster:1,dnsrecon:1,hashcat:1,hydra:1,john:1,nikto:1,tcptraceroute:1,theharvester:1,crtsh:1,tshark:1,wpscan:1,"zap-baseline.py":1};

  function el(t,c,x){var e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=String(x);return e}
  function get(p){return fetch(p,{credentials:"same-origin"}).then(function(r){if(!r.ok)throw new Error(p+" "+r.status);return r.json()})}
  function stat(box,k,v){var d=el("div");d.appendChild(el("div","k",k));d.appendChild(el("div","v",v));box.appendChild(d)}
  function pick(o,ks){for(var i=0;i<ks.length;i++){if(o&&o[ks[i]]!=null&&o[ks[i]]!=="")return o[ks[i]]}return ""}
  function trunc(s,n){s=String(s==null?"":s);return s.length>n?s.slice(0,n)+"\u2026":s}

  // --- per-tool-type category + one-line summary (all text-only, never raw HTML injection) ---
  function category(name){
    if(SCAN_TOOLS[name])return "scan";
    if(name==="shell")return "cmd";
    if(name==="agent_browser")return "browser";
    if(name==="proxy")return "proxy";
    if(name==="apply_patch")return "patch";
    if(name==="load_skill")return "skill";
    if(name==="notes"||name==="memory")return "notes";
    if(name==="todo")return "todo";
    if(name==="wait_for_user")return "wait";
    if(name==="view_image")return "image";
    if(name==="thinking")return "think";
    if(name==="finish")return "finish";
    if(name==="web_search")return "search";
    if(name==="coverage")return "coverage";
    if(name==="threat_model")return "threat";
    if(name&&name.indexOf("mcp")===0)return "mcp";
    return "generic";
  }
  var CATEGORY_SUMMARY={
    scan:function(a){return pick(a,["target","url","domain","host"])||"(no target)"},
    cmd:function(a){return trunc(pick(a,["command","cmd"]),140)},
    browser:function(a){return trunc(pick(a,["action","url"]),140)},
    proxy:function(a){return trunc(pick(a,["action","url","request"]),140)},
    patch:function(a){return trunc(pick(a,["path","file"]),140)},
    skill:function(a){return pick(a,["name","skill"])},
    notes:function(a){return trunc(pick(a,["content","text"]),140)},
    todo:function(a){return trunc(pick(a,["content","text","title"]),140)},
    wait:function(a){return trunc(pick(a,["question","prompt"]),140)},
    image:function(a){return pick(a,["path","url"])},
    think:function(a){return trunc(pick(a,["thought","content"]),140)},
    finish:function(a){return trunc(pick(a,["summary","message"]),140)},
    search:function(a){return trunc(pick(a,["query"]),140)},
    coverage:function(a){return trunc(pick(a,["area","endpoint"]),140)},
    threat:function(a){return trunc(pick(a,["component","asset"]),140)},
    mcp:function(a){return trunc(JSON.stringify(a||{}),140)},
    generic:function(a){return trunc(JSON.stringify(a||{}),140)}
  };

  function toolCard(ev){
    var d=ev.data||{}, cat=category(d.tool_name), status=(d.status||"running").toLowerCase();
    var card=el("div","tool"); var head=el("div","tool-head");
    head.appendChild(el("span","tool-tag",cat));
    head.appendChild(el("span","tool-name",d.tool_name||"tool"));
    head.appendChild(el("span","status-"+status,status));
    head.appendChild(el("span","tool-agent",d.agent_id||""));
    card.appendChild(head);
    var line=el("div","tool-line",(CATEGORY_SUMMARY[cat]||CATEGORY_SUMMARY.generic)(d.args||{}));
    card.appendChild(line);
    var body=el("div","tool-body");
    var argsPre=el("pre","",JSON.stringify(d.args||{},null,2));body.appendChild(argsPre);
    if(d.result!==undefined){
      var resPre=el("pre","",trunc(typeof d.result==="string"?d.result:JSON.stringify(d.result,null,2),4000));
      body.appendChild(resPre);
    }
    card.appendChild(body);
    head.addEventListener("click",function(){body.classList.toggle("open")});
    return card;
  }

  function renderActivity(events){
    var box=document.getElementById("activity");box.textContent="";
    var tools=(events||[]).filter(function(e){return e.type==="tool"});
    tools.sort(function(a,b){return (a.timestamp||"")<(b.timestamp||"")?-1:1});
    tools.forEach(function(ev){box.appendChild(toolCard(ev))});
    document.getElementById("noactivity").hidden=tools.length>0;
  }

  function render(run,vulns,report){
    document.getElementById("target").textContent=pick(run,["run_name"])||"";
    var st=document.getElementById("status");st.textContent=run.status||"unknown";
    var box=document.getElementById("stats");box.textContent="";
    stat(box,"Mode",run.scan_mode||"-");stat(box,"Started",run.start_time||"-");stat(box,"Ended",run.end_time||"-");
    var counts={};vulns.forEach(function(v){var s=String(pick(v,["severity"])).toLowerCase()||"info";counts[s]=(counts[s]||0)+1});
    SEV.forEach(function(s){stat(box,s,counts[s]||0)});
    var tb=document.getElementById("vulns");tb.textContent="";
    vulns.forEach(function(v){var tr=el("tr");var s=String(pick(v,["severity"])).toLowerCase();
      tr.appendChild(el("td","sev "+s,s||"-"));
      tr.appendChild(el("td","",pick(v,["title","name","id"])||"(untitled)"));
      tr.appendChild(el("td","",pick(v,["endpoint","url","target"])||""));tb.appendChild(tr)});
    document.getElementById("novulns").hidden=vulns.length>0;
    if(report){var r=document.getElementById("report");r.textContent=report;r.className=""}
    DONE=!!run.finished;
  }
  function tick(){
    Promise.all([get("/api/run"),get("/api/vulnerabilities"),get("/api/report"),get("/api/transcript")]).then(function(a){
      document.getElementById("err").hidden=true;
      render(a[0]||{},Array.isArray(a[1])?a[1]:[],(a[2]||{}).markdown||"");
      renderActivity((a[3]||{}).events);
    }).catch(function(e){var m=document.getElementById("err");m.hidden=false;m.textContent="Could not load run data: "+e.message+
      " (open the tokened link printed by `riftavyr-agent view`)"}).then(function(){if(!DONE)setTimeout(tick,2000)});
  }
  tick();
})();
</script></body></html>
"""
