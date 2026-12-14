// SentinelX Intelligence Center UI. Uses the existing authenticated API helper.
async function loadIntelligenceCenter(){
 const [risk,change,alerts,agents]=await Promise.all([
  api("/api/intel/risk"),api("/api/intel/change"),api("/api/intel/alerts"),api("/api/intel/agents")
 ]);
 const el=id=>document.getElementById(id);
 el("ixSites").textContent=risk.items.length;
 el("ixHigh").textContent=risk.items.filter(x=>["High","Critical"].includes(x.band)).length;
 el("ixChanges").textContent=change.items.length;
 el("ixAlerts").textContent=alerts.items.filter(x=>x.status==="Open").length;
 el("ixRiskRows").innerHTML=risk.items.map(x=>`<tr><td><b>${esc(x.site)}</b></td><td>${esc(x.region)}</td><td><b>${x.risk_score}</b>/100</td><td><span class="tag ${x.band==="Critical"?"red":x.band==="High"?"amber":"green"}">${esc(x.band)}</span></td><td>${esc(x.confidence)}</td></tr>`).join("")||'<tr><td colspan="5">No sites registered</td></tr>';
 el("ixAgents").innerHTML=agents.agents.map(x=>`<div class="item"><div><strong>${esc(x.name)}</strong><small>${esc(x.role)}</small></div><span class="pill">${esc(x.status)}</span></div>`).join("");
 el("ixChangeRows").innerHTML=change.items.slice(0,8).map(x=>`<div class="item"><div><strong>${esc(x.site)} · ${esc(x.indicator)}</strong><small>${esc(x.provider)} · ${esc(x.change_level)} lead · ${esc(x.confidence)} confidence</small></div><span class="pill">${x.synthetic?"SYNTHETIC":"REVIEW"}</span></div>`).join("")||'<div class="empty">No observation leads yet.</div>';
 el("ixAlertRows").innerHTML=alerts.items.map(x=>`<div class="item"><div><strong>${esc(x.title)}</strong><small>${esc(x.description)} · ${esc(x.site_name||"Workspace")} · ${esc(x.status)}</small></div>${x.status==="Open"?`<button class="btn" onclick="ackIntelligenceAlert(${x.id})">Acknowledge</button>`:'<span class="tag green">Acknowledged</span>'}</div>`).join("")||'<div class="empty">No generated alerts. Alert rules have not been configured.</div>';
}
async function ackIntelligenceAlert(id){
 authorized(async()=>{try{await api("/api/intel/alerts/"+id+"/acknowledge",{method:"POST",write:true});notify("Alert acknowledged and audited");await loadIntelligenceCenter()}catch(e){notify(e.message)}});
}
const previousLoadPage=loadPage;
loadPage=async function(p){if(p==="intelcenter"){try{await loadIntelligenceCenter()}catch(e){notify(e.message)}return}return previousLoadPage(p)};
