import os, json, sqlite3, hashlib, csv, io, secrets
from datetime import datetime, timezone
from pathlib import Path
from fastapi import FastAPI, HTTPException, Header
from fastapi.responses import HTMLResponse, StreamingResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
import urllib.request, urllib.error

DB = os.getenv("DATABASE_PATH", "sentinelx.db")
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "change-this-demo-token")
app = FastAPI(title="SentinelX AI", version="0.2.0", description="Defensive security assessment demo")
app.mount("/static", StaticFiles(directory="static"), name="static")

def db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

def init():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS assets(id INTEGER PRIMARY KEY, name TEXT, kind TEXT, locator TEXT, environment TEXT, scope_status TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, asset_id INTEGER, title TEXT, severity TEXT, confidence TEXT, status TEXT, category TEXT, description TEXT, remediation TEXT, simulated INTEGER DEFAULT 1, created_at TEXT);
    CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, name TEXT, asset_id INTEGER, status TEXT, progress INTEGER, mode TEXT, created_at TEXT, completed_at TEXT);
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, actor TEXT, action TEXT, detail TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS policies(id INTEGER PRIMARY KEY, name TEXT, enabled INTEGER, description TEXT);
    CREATE TABLE IF NOT EXISTS geo_sites(
      id INTEGER PRIMARY KEY, name TEXT NOT NULL, asset_type TEXT NOT NULL,
      latitude REAL NOT NULL, longitude REAL NOT NULL, criticality TEXT NOT NULL,
      region TEXT NOT NULL, notes TEXT NOT NULL, synthetic INTEGER DEFAULT 1,
      created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS intelligence_alerts(
      id INTEGER PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL,
      category TEXT NOT NULL, site_id INTEGER, description TEXT NOT NULL,
      source_type TEXT NOT NULL, synthetic INTEGER DEFAULT 1,
      status TEXT DEFAULT 'Open', created_at TEXT NOT NULL,
      FOREIGN KEY(site_id) REFERENCES geo_sites(id));
    CREATE TABLE IF NOT EXISTS geo_observations(
      id INTEGER PRIMARY KEY, site_id INTEGER NOT NULL, provider TEXT NOT NULL,
      product TEXT NOT NULL, observed_at TEXT NOT NULL, cloud_cover REAL,
      indicator TEXT NOT NULL, indicator_value REAL, change_level TEXT NOT NULL,
      confidence TEXT NOT NULL, source_url TEXT, synthetic INTEGER DEFAULT 1,
      notes TEXT NOT NULL, created_at TEXT NOT NULL,
      FOREIGN KEY(site_id) REFERENCES geo_sites(id));
    """)
    if c.execute("SELECT COUNT(*) FROM assets").fetchone()[0] == 0:
        now = datetime.now(timezone.utc).isoformat()
        assets = [
          ("Northstar Customer Portal","Web application","https://portal.example.test","Production","Demo scope"),
          ("Payments API","API","https://api.example.test","Production","Demo scope"),
          ("Engineering Git","Repository","git://git.example.test/platform","Development","Demo scope"),
          ("Staging Cluster","Cloud environment","staging.example.test","Staging","Demo scope"),
          ("Identity Service","Service","https://identity.example.test","Production","Demo scope")]
        c.executemany("INSERT INTO assets(name,kind,locator,environment,scope_status,created_at) VALUES(?,?,?,?,?,?)", [(*x,now) for x in assets])
        findings = [
          (1,"Missing Content-Security-Policy","Medium","High","Open","Security misconfiguration","The demo observation indicates that a restrictive Content-Security-Policy was not present in the supplied evidence.","Define a restrictive CSP, test it in report-only mode, then enforce it."),
          (1,"Session cookie review required","Low","Medium","Open","Authentication","Cookie security attributes have not been evidenced in this sample assessment.","Verify Secure, HttpOnly and an appropriate SameSite policy."),
          (2,"API authorization review","High","Medium","In review","Broken access control","A route-level authorization review is recommended. This is a review item, not a confirmed exploit.","Add object-level authorization checks and automated negative tests."),
          (3,"Dependency inventory incomplete","Medium","High","Open","Supply chain","The sample repository record has no attached SBOM.","Generate an SBOM and continuously monitor dependency advisories."),
          (4,"Administrative surface exposure review","High","Low","Open","Insecure design","The sample environment requires an administrative exposure review; no live probing was performed.","Restrict administrative interfaces through identity-aware access controls.")]
        c.executemany("""INSERT INTO findings(asset_id,title,severity,confidence,status,category,description,remediation,simulated,created_at)
        VALUES(?,?,?,?,?,?,?,?,1,?)""", [(*x,now) for x in findings])
        c.executemany("INSERT INTO scans(name,asset_id,status,progress,mode,created_at,completed_at) VALUES(?,?,?,?,?,?,?)", [
          ("Baseline web review",1,"Completed",100,"Simulated",now,now),
          ("API posture review",2,"Completed",100,"Simulated",now,now),
          ("Repository hygiene review",3,"Completed",100,"Simulated",now,now)])
        c.executemany("INSERT INTO policies(name,enabled,description) VALUES(?,?,?)", [
          ("Require registered scope",1,"Assessment jobs must reference a registered asset."),
          ("Human approval for intrusive tests",1,"Intrusive testing is disabled in this demonstration."),
          ("Block private and link-local destinations",1,"Outbound collection must reject private, loopback and link-local addresses."),
          ("Record administrative events",1,"Administrative changes are written to the audit log.")])
        c.execute("INSERT INTO audit(actor,action,detail,created_at) VALUES(?,?,?,?)",("system","Demo initialized","Seeded demonstration workspace",now))
    if c.execute("SELECT COUNT(*) FROM geo_sites").fetchone()[0] == 0:
        # Synthetic demo coordinates near Nairobi; these are not real facilities.
        sites = [
          ("Demo Water Utility","Water infrastructure",-1.2864,36.8172,"Critical","Nairobi Metro","Synthetic demonstration location; not an operational facility."),
          ("Demo Power Substation","Electricity infrastructure",-1.3008,36.8296,"Critical","Nairobi Metro","Synthetic demonstration location; not an operational facility."),
          ("Demo Telecom Exchange","Telecommunications",-1.2741,36.8058,"High","Nairobi Metro","Synthetic demonstration location; not an operational facility.")]
        c.executemany("INSERT INTO geo_sites(name,asset_type,latitude,longitude,criticality,region,notes,synthetic,created_at) VALUES(?,?,?,?,?,?,?,1,?)", [(*x,now) for x in sites])
        observations = [
          (1,"Sentinel-2","S2 L2A","2026-11-18T08:12:00Z",12.4,"NDVI",0.31,"Low","Illustrative","",1,"Synthetic demonstration indicator; not derived from a satellite scene."),
          (1,"Landsat","Landsat Collection 2 Level-2","2026-11-10T07:54:00Z",8.1,"NDWI",0.18,"Moderate","Illustrative","",1,"Synthetic demonstration indicator; not derived from a satellite scene."),
          (2,"Sentinel-2","S2 L2A","2026-11-18T08:12:00Z",5.7,"NDBI",0.42,"Low","Illustrative","",1,"Synthetic demonstration indicator; not derived from a satellite scene."),
          (3,"Planet Labs","PlanetScope (sample metadata)","2026-11-20T07:30:00Z",None,"Visual review","N/A","Review","Illustrative","",1,"Synthetic sample record; Planet imagery/API access is not connected.")]
        c.executemany("INSERT INTO geo_observations(site_id,provider,product,observed_at,cloud_cover,indicator,indicator_value,change_level,confidence,source_url,synthetic,notes,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?, ?,?)", [(*x,now) for x in observations])
    if c.execute("SELECT COUNT(*) FROM intelligence_alerts").fetchone()[0] == 0:
        c.execute("INSERT INTO intelligence_alerts(title,severity,category,site_id,description,source_type,synthetic,status,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
          ("Demonstration observation requires analyst review","Medium","Earth observation",1,"Synthetic sample observation is marked Moderate. Compare independently sourced scenes before treating this as a real environmental or infrastructure change.","Synthetic demo seed",1,"Open",datetime.now(timezone.utc).isoformat()))
    c.commit(); c.close()

@app.on_event("startup")
def startup(): init()

def auth(x_admin_token):
    if not x_admin_token or not secrets.compare_digest(x_admin_token, ADMIN_TOKEN):
        raise HTTPException(401, "Valid X-Admin-Token required")

def audit(actor, action, detail):
    c=db(); c.execute("INSERT INTO audit(actor,action,detail,created_at) VALUES(?,?,?,?)",
        (actor,action,detail,datetime.now(timezone.utc).isoformat())); c.commit(); c.close()

class AssetIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    kind: str
    locator: str
    environment: str = "Development"
    scope_status: str = "Pending authorization"

class ScanIn(BaseModel):
    asset_id: int
    name: str = "Baseline security review"

class FindingUpdate(BaseModel):
    status: str

@app.get("/", response_class=HTMLResponse)
def home(): return Path("static/index.html").read_text()

@app.get("/api/health")
def health():
    return {"status":"healthy","service":"sentinelx-api","mode":"demo","timestamp":datetime.now(timezone.utc).isoformat()}

@app.get("/api/overview")
def overview():
    c=db()
    result={
      "assets":c.execute("SELECT COUNT(*) FROM assets").fetchone()[0],
      "findings":c.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
      "critical":c.execute("SELECT COUNT(*) FROM findings WHERE severity='Critical' AND status!='Resolved'").fetchone()[0],
      "open":c.execute("SELECT COUNT(*) FROM findings WHERE status!='Resolved'").fetchone()[0],
      "scans":c.execute("SELECT COUNT(*) FROM scans").fetchone()[0],
      "recent": [dict(x) for x in c.execute("""SELECT s.*,a.name asset_name FROM scans s LEFT JOIN assets a ON a.id=s.asset_id ORDER BY s.id DESC LIMIT 6""")],
      "severity":[dict(x) for x in c.execute("SELECT severity,COUNT(*) count FROM findings GROUP BY severity")],
      "activity":[dict(x) for x in c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 8")]
    }
    c.close(); return result

@app.get("/api/assets")
def assets():
    c=db(); rows=[dict(x) for x in c.execute("SELECT * FROM assets ORDER BY id DESC")]; c.close(); return rows

@app.post("/api/assets")
def create_asset(item:AssetIn, x_admin_token:str=Header(default=None)):
    auth(x_admin_token)
    c=db(); cur=c.execute("INSERT INTO assets(name,kind,locator,environment,scope_status,created_at) VALUES(?,?,?,?,?,?)",
        (item.name,item.kind,item.locator,item.environment,item.scope_status,datetime.now(timezone.utc).isoformat()))
    aid=cur.lastrowid; c.commit(); c.close(); audit("admin","Asset created",f"Asset #{aid}: {item.name}")
    return {"id":aid,"message":"Asset registered. Authorization must be verified before real testing."}

@app.get("/api/findings")
def findings():
    c=db(); rows=[dict(x) for x in c.execute("""SELECT f.*,a.name asset_name FROM findings f LEFT JOIN assets a ON a.id=f.asset_id ORDER BY CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END, f.id DESC""")]; c.close(); return rows

@app.patch("/api/findings/{fid}")
def update_finding(fid:int, item:FindingUpdate, x_admin_token:str=Header(default=None)):
    auth(x_admin_token)
    if item.status not in ["Open","In review","Accepted risk","Resolved"]: raise HTTPException(400,"Invalid status")
    c=db(); cur=c.execute("UPDATE findings SET status=? WHERE id=?",(item.status,fid)); c.commit(); c.close()
    if cur.rowcount==0: raise HTTPException(404,"Finding not found")
    audit("admin","Finding updated",f"Finding #{fid} status: {item.status}")
    return {"ok":True}

@app.get("/api/scans")
def scans():
    c=db(); rows=[dict(x) for x in c.execute("SELECT s.*,a.name asset_name FROM scans s LEFT JOIN assets a ON a.id=s.asset_id ORDER BY s.id DESC")]; c.close(); return rows

@app.post("/api/scans")
def create_scan(item:ScanIn, x_admin_token:str=Header(default=None)):
    auth(x_admin_token)
    c=db(); asset=c.execute("SELECT * FROM assets WHERE id=?",(item.asset_id,)).fetchone()
    if not asset: c.close(); raise HTTPException(404,"Asset not found")
    if asset["scope_status"] != "Demo scope": c.close(); raise HTTPException(403,"Asset is not in the demonstration scope.")
    now=datetime.now(timezone.utc).isoformat()
    cur=c.execute("INSERT INTO scans(name,asset_id,status,progress,mode,created_at,completed_at) VALUES(?,?, 'Completed',100,'Simulated',?,?)",
        (item.name,item.asset_id,now,now))
    sid=cur.lastrowid; c.commit(); c.close()
    audit("admin","Assessment executed",f"Simulated assessment #{sid} on asset #{item.asset_id}")
    return {"id":sid,"status":"Completed","mode":"Simulated","notice":"No network requests or active security tests were performed."}

@app.get("/api/policies")
def policies():
    c=db(); rows=[dict(x) for x in c.execute("SELECT * FROM policies")]; c.close(); return rows

@app.patch("/api/policies/{pid}")
def policy(pid:int, enabled:bool, x_admin_token:str=Header(default=None)):
    auth(x_admin_token)
    c=db(); cur=c.execute("UPDATE policies SET enabled=? WHERE id=?",(int(enabled),pid)); c.commit(); c.close()
    if cur.rowcount==0: raise HTTPException(404,"Policy not found")
    audit("admin","Policy changed",f"Policy #{pid} enabled={enabled}")
    return {"ok":True}

@app.get("/api/audit")
def audit_logs():
    c=db(); rows=[dict(x) for x in c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200")]; c.close(); return rows

class GeoSiteIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    asset_type: str = "Critical infrastructure"
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)
    criticality: str = "High"
    region: str = "Unspecified"
    notes: str = ""

@app.get("/api/geo/sites")
def geo_sites():
    c=db(); rows=[dict(x) for x in c.execute("SELECT * FROM geo_sites ORDER BY criticality='Critical' DESC, name")]; c.close(); return rows

@app.post("/api/geo/sites")
def create_geo_site(item:GeoSiteIn, x_admin_token:str=Header(default=None)):
    auth(x_admin_token)
    if item.criticality not in ["Critical","High","Medium","Low"]: raise HTTPException(400,"Invalid criticality")
    now=datetime.now(timezone.utc).isoformat(); c=db()
    cur=c.execute("INSERT INTO geo_sites(name,asset_type,latitude,longitude,criticality,region,notes,synthetic,created_at) VALUES(?,?,?,?,?,?,?,1,?)",(item.name,item.asset_type,item.latitude,item.longitude,item.criticality,item.region,item.notes or "User-added demo site; verify coordinates and ownership.",now))
    sid=cur.lastrowid; c.commit(); c.close(); audit("admin","Geospatial site created",f"Site #{sid}: {item.name}")
    return {"id":sid,"message":"Demo geospatial site registered. Verify location and authorization before operational use."}

@app.get("/api/geo/sites.geojson")
def geo_sites_geojson():
    c=db(); rows=[dict(x) for x in c.execute("SELECT * FROM geo_sites")]; c.close()
    features=[]
    for site in rows:
        features.append({"type":"Feature","id":site["id"],"geometry":{"type":"Point","coordinates":[site["longitude"],site["latitude"]]},"properties":{k:v for k,v in site.items() if k not in ["latitude","longitude"]}})
    return {"type":"FeatureCollection","features":features}

@app.get("/api/geo/observations")
def geo_observations(site_id:int|None=None):
    c=db(); q="SELECT o.*,s.name site_name FROM geo_observations o JOIN geo_sites s ON s.id=o.site_id"; args=()
    if site_id is not None: q+=" WHERE o.site_id=?"; args=(site_id,)
    q+=" ORDER BY observed_at DESC"; rows=[dict(x) for x in c.execute(q,args)]; c.close(); return rows

@app.get("/api/geo/summary")
def geo_summary():
    c=db(); sites=c.execute("SELECT COUNT(*) FROM geo_sites").fetchone()[0]; critical=c.execute("SELECT COUNT(*) FROM geo_sites WHERE criticality='Critical'").fetchone()[0]
    obs=c.execute("SELECT COUNT(*) FROM geo_observations").fetchone()[0]; providers=[dict(x) for x in c.execute("SELECT provider,COUNT(*) count,MAX(observed_at) latest FROM geo_observations GROUP BY provider")]; c.close()
    return {"sites":sites,"critical_sites":critical,"observations":obs,"providers":providers,"demo_notice":"Seeded sites and observations are synthetic demonstration records, not verified infrastructure or satellite-derived measurements."}

@app.get("/api/geo/providers")
def geo_providers():
    return {"providers":[
      {"name":"Sentinel-2","status":"Catalog search available","source":"Element 84 Earth Search STAC","collections":["sentinel-2-l2a"],"note":"Searches public scene metadata; imagery processing is not enabled in this demo."},
      {"name":"Landsat","status":"Catalog search available","source":"Element 84 Earth Search STAC","collections":["landsat-c2-l2"],"note":"Searches public scene metadata; imagery processing is not enabled in this demo."},
      {"name":"Planet Labs","status":"Credentials required","source":"Planet Data API","collections":[],"note":"Add PLANET_API_KEY server-side after confirming account entitlement and permitted use."}]}

@app.get("/api/geo/catalog")
def geo_catalog(provider:str="Sentinel-2", site_id:int=1, days:int=30):
    if provider not in ["Sentinel-2","Landsat"]: raise HTTPException(400,"Catalog search currently supports Sentinel-2 and Landsat. Planet requires an entitled API key and is shown as a planned provider adapter.")
    if days<1 or days>365: raise HTTPException(400,"days must be between 1 and 365")
    c=db(); site=c.execute("SELECT * FROM geo_sites WHERE id=?",(site_id,)).fetchone(); c.close()
    if not site: raise HTTPException(404,"Geospatial site not found")
    lat,lon=site["latitude"],site["longitude"]; pad=0.08
    from datetime import timedelta
    end=datetime.now(timezone.utc); start=end-timedelta(days=days)
    collection="sentinel-2-l2a" if provider=="Sentinel-2" else "landsat-c2-l2"
    payload={"collections":[collection],"bbox":[lon-pad,lat-pad,lon+pad,lat+pad],"datetime":f"{start.isoformat().replace('+00:00','Z')}/{end.isoformat().replace('+00:00','Z')}","limit":10,"sortby":[{"field":"properties.datetime","direction":"desc"}]}
    req=urllib.request.Request("https://earth-search.aws.element84.com/v1/search",data=json.dumps(payload).encode(),headers={"Content-Type":"application/json","Accept":"application/geo+json"},method="POST")
    try:
        with urllib.request.urlopen(req,timeout=18) as response: data=json.loads(response.read().decode())
        items=[]
        for f in data.get("features",[]):
            props=f.get("properties",{}); items.append({"id":f.get("id"),"collection":f.get("collection"),"datetime":props.get("datetime"),"cloud_cover":props.get("eo:cloud_cover"),"platform":props.get("platform"),"instruments":props.get("instruments"),"thumbnail":(f.get("assets",{}).get("thumbnail") or {}).get("href"),"self":(f.get("links",[]) or [{}])[0].get("href")})
        return {"provider":provider,"site":site["name"],"count":len(items),"items":items,"source":"Element 84 Earth Search STAC API","notice":"Catalog metadata only. No imagery has been downloaded or analyzed."}
    except Exception as e:
        raise HTTPException(502,f"Satellite catalog unavailable: {type(e).__name__}. Try again later; demo observations remain available.")

@app.get("/api/report.json")
def report_json():
    c=db()
    data={"generated_at":datetime.now(timezone.utc).isoformat(),
      "notice":"Demonstration data. Findings are simulated and are not evidence of a live assessment.",
      "assets":[dict(x) for x in c.execute("SELECT * FROM assets")],
      "findings":[dict(x) for x in c.execute("SELECT * FROM findings")],
      "assessments":[dict(x) for x in c.execute("SELECT * FROM scans")]}
    c.close(); return JSONResponse(data,headers={"Content-Disposition":"attachment; filename=sentinelx-report.json"})

@app.get("/api/report.csv")
def report_csv():
    c=db(); rows=c.execute("""SELECT f.id,a.name asset,f.title,f.severity,f.confidence,f.status,f.category,f.description,f.remediation,f.simulated
    FROM findings f LEFT JOIN assets a ON a.id=f.asset_id""").fetchall(); c.close()
    s=io.StringIO(); w=csv.writer(s); w.writerow(["id","asset","title","severity","confidence","status","category","description","remediation","simulated"])
    for r in rows: w.writerow(list(r))
    return StreamingResponse(iter([s.getvalue()]),media_type="text/csv",headers={"Content-Disposition":"attachment; filename=sentinelx-findings.csv"})

@app.post("/api/analyst")
def analyst(payload:dict):
    question=str(payload.get("question","")).strip()
    if not question: raise HTTPException(400,"Question is required")
    # Safe deterministic demo response; connect a model provider behind a policy gateway for production.
    c=db(); fs=[dict(x) for x in c.execute("SELECT title,severity,category,description,remediation FROM findings WHERE status!='Resolved'")]; c.close()
    answer=("Demo analyst mode: no external model is connected. Based on the seeded assessment records, prioritize the High-severity API authorization review and administrative-surface review, then address Medium configuration and supply-chain hygiene items. "
            "Treat these as simulated review prompts, not confirmed vulnerabilities. For each item, verify the affected component, collect reproducible evidence, assess business impact, and retest after remediation. "
            "Never run intrusive tests outside a separately approved scope.")
    return {"answer":answer,"context_findings":len(fs),"mode":"deterministic-demo"}


# SentinelX Intelligence API — explainable, evidence-linked, defensive decision support.
# Risk scores are prioritization aids, not predictions. Demo source records remain synthetic.
@app.get("/api/intel/risk")
def intelligence_risk():
    c=db()
    sites=[dict(x) for x in c.execute("SELECT * FROM geo_sites ORDER BY id")]
    observations=[dict(x) for x in c.execute("SELECT * FROM geo_observations ORDER BY observed_at DESC")]
    c.close()
    latest={}
    for o in observations:
        latest.setdefault(o["site_id"],o)
    output=[]
    for s in sites:
        score={"Critical":72,"High":58,"Medium":38,"Low":20}.get(s["criticality"],35)
        factors=[{"factor":"Declared asset criticality","impact":score,"source":"geo_sites.criticality"}]
        obs=latest.get(s["id"])
        if obs:
            delta={"High":18,"Moderate":10,"Low":3}.get(obs.get("change_level"),0)
            score=min(100,score+delta)
            factors.append({"factor":"Latest observation change level","impact":delta,"source":obs.get("provider","Unknown")+" / "+obs.get("product","")})
        else:
            factors.append({"factor":"Observation coverage","impact":0,"source":"No linked observation"})
        output.append({"site_id":s["id"],"site":s["name"],"region":s["region"],"criticality":s["criticality"],"risk_score":score,"band":"Critical" if score>=80 else "High" if score>=60 else "Moderate" if score>=40 else "Low","confidence":"Low" if s.get("synthetic",1) else "Review required","factors":factors,"data_status":"Synthetic demonstration inputs" if s.get("synthetic",1) else "Requires analyst validation"})
    return {"items":sorted(output,key=lambda x:x["risk_score"],reverse=True),"method":"Transparent weighted heuristic v0.2","disclaimer":"Not a validated risk model. Scores use declared criticality and the latest stored observation only; seeded inputs are synthetic."}

@app.get("/api/intel/change")
def intelligence_change():
    c=db()
    rows=[dict(x) for x in c.execute("""SELECT o.*,s.name site_name,s.region FROM geo_observations o JOIN geo_sites s ON s.id=o.site_id ORDER BY o.observed_at DESC LIMIT 100""")]
    c.close()
    items=[]
    for x in rows:
        items.append({"site_id":x["site_id"],"site":x["site_name"],"region":x["region"],"observed_at":x["observed_at"],"indicator":x["indicator"],"value":x["indicator_value"],"change_level":x["change_level"],"confidence":x["confidence"],"provider":x["provider"],"product":x["product"],"synthetic":bool(x.get("synthetic",1)),"interpretation":"Review candidate only; a single observation is not a temporal change measurement."})
    return {"items":items,"baseline_available":False,"message":"True change intelligence requires comparable, cloud-masked scenes from at least two dates. Current records are displayed as observation leads, not confirmed change detections."}

@app.get("/api/intel/alerts")
def intelligence_alerts():
    c=db()
    rows=[dict(x) for x in c.execute("""SELECT a.*,s.name site_name FROM intelligence_alerts a LEFT JOIN geo_sites s ON s.id=a.site_id ORDER BY a.id DESC LIMIT 100""")]
    c.close()
    return {"items":rows,"count":len(rows),"notice":"Alerts are generated from demonstration records and must not be interpreted as live incident notifications."}

@app.post("/api/intel/alerts/{alert_id}/acknowledge")
def acknowledge_intelligence_alert(alert_id:int,x_admin_token:str=Header(default=None)):
    auth(x_admin_token)
    c=db(); cur=c.execute("UPDATE intelligence_alerts SET status='Acknowledged' WHERE id=?",(alert_id,)); c.commit(); c.close()
    if cur.rowcount==0: raise HTTPException(404,"Alert not found")
    audit("admin","Intelligence alert acknowledged",f"Alert #{alert_id}")
    return {"ok":True,"status":"Acknowledged"}

@app.get("/api/intel/agents")
def intelligence_agents():
    return {"agents":[
      {"name":"Geo Analyst","role":"Scene metadata, observation quality and AOI context","mode":"Advisory","status":"Ready"},
      {"name":"Risk Analyst","role":"Explainable asset exposure prioritization","mode":"Rules-based","status":"Ready"},
      {"name":"Change Analyst","role":"Baseline/current scene comparison and confidence review","mode":"Evidence-gated","status":"Baseline required"},
      {"name":"Cyber Analyst","role":"Correlate authorized assets and validated security findings","mode":"Human-approved","status":"Demo only"}],
      "safety":"No autonomous scanning, exploitation, or external actions are enabled. Agent outputs are advisory and evidence-bound."}
