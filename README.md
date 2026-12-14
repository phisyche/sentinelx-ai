# SentinelX AI — defensive cybersecurity demo

A deployable proof of concept for an AI-assisted defensive security assessment platform.

## Included
- Dark enterprise dashboard with KPI cards and severity visualizations
- Asset inventory and scope labels
- Simulated assessment jobs (no network probing)
- Findings register and status updates
- Demo AI analyst endpoint (deterministic; no model API key required)
- Policies and audit log
- JSON and CSV report exports
- FastAPI backend, SQLite persistence, Docker deployment

## Run locally
Requires Python 3.11+.

```bash
python -m venv .venv
# macOS/Linux: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app:app --reload
```
Open http://localhost:8000

## Run with Docker
```bash
cp .env.example .env
# Edit .env and set a strong ADMIN_TOKEN
docker compose up --build -d
```
Open http://localhost:10000

## Demo admin token
The browser asks for an admin token when you perform a write action. For local demo only, the default is `change-this-demo-token`. Set `ADMIN_TOKEN` before exposing the service.

## API
- `GET /api/health`
- `GET /api/overview`
- `GET /api/assets`
- `POST /api/assets` (admin token)
- `GET /api/findings`
- `PATCH /api/findings/{id}` (admin token)
- `GET /api/scans`
- `POST /api/scans` (admin token; simulated only)
- `GET /api/policies`
- `PATCH /api/policies/{id}?enabled=true|false` (admin token)
- `GET /api/audit`
- `GET /api/report.json`
- `GET /api/report.csv`
- `POST /api/analyst`

Write endpoints require `X-Admin-Token`.

## Important security boundary
This project is a proof of concept, not a production penetration-testing product. Assessment creation is simulated and makes no outbound requests. Do not expose the demo publicly with the default token. Before production, add SSO/MFA, tenant isolation, CSRF protection, rate limiting, managed secrets, PostgreSQL, background workers, immutable audit storage, authorization verification, strict egress controls, SSRF defenses, and independent security testing. Only integrate active scanners for assets with documented authorization and an approved rules-of-engagement record.


## GeoIntelligence demo extension

The application now includes a geospatial workspace for critical-infrastructure protection:

- Leaflet map with synthetic demonstration sites around Nairobi. These are fictional coordinates and must not be treated as real facilities.
- Geospatial site and observation APIs (`/api/geo/sites`, `/api/geo/observations`, `/api/geo/summary`, `/api/geo/providers`).
- Sentinel-2 and Landsat scene metadata discovery through the public Element 84 Earth Search STAC API (`/api/geo/catalog`). This retrieves catalog metadata only; it does not download, process, or analyze imagery.
- Planet Labs is represented as a provider adapter requiring a server-side API key and account entitlement. No Planet credentials are included or requested in the browser.
- Sample NDVI/NDWI/NDBI values and observation records are explicitly synthetic. They are not measurements derived from satellite scenes.

### Geospatial endpoints

- `GET /api/geo/sites` — list mapped demo sites.
- `GET /api/geo/sites.geojson` — export mapped sites as a GeoJSON FeatureCollection.
- `POST /api/geo/sites` — add a site; requires `X-Admin-Token`.
- `GET /api/geo/observations` — list observation records; optional `site_id`.
- `GET /api/geo/summary` — site and observation counts.
- `GET /api/geo/providers` — provider readiness and connector notes.
- `GET /api/geo/catalog?provider=Sentinel-2&site_id=1&days=30` — search Sentinel-2 or Landsat STAC metadata for a small bounding box around a selected site.

### Deployment notes

The Dockerfile binds to Render's `PORT` environment variable (defaulting to 10000). The current demo still uses SQLite and is not configured for durable production data. For a persistent deployment, migrate to managed PostgreSQL/PostGIS and store raster products in object storage.

### Next implementation stages

1. PostgreSQL/PostGIS schema and spatial queries.
2. AOI polygon drawing, GeoJSON upload, and vector/raster overlays.
3. Sentinel-2/Landsat raster acquisition and processing (cloud masking, NDVI, NDWI, NDBI, change detection).
4. Planet Data API integration using server-side credentials and verified licensing.
5. Explainable geo-cyber prioritization after geospatial sites are explicitly linked to authorized cyber assets and validated findings.

All current cyber assessments remain simulated. Satellite change indicators are leads for human review, not evidence of intrusion or malicious activity.

## Render deployment

A `render.yaml` Blueprint is included for a free Frankfurt-region Docker web service. It generates an `ADMIN_TOKEN` and uses `/api/health` as the health check. The free service has ephemeral storage and may sleep when idle; this configuration is suitable for a disposable demonstration, not persistent production data. For durable operation, provision managed PostgreSQL/PostGIS and migrate away from SQLite.


## SentinelX Intelligence Platform v0.2 branch

This branch adds a GeoCyber Intelligence workspace and defensive intelligence APIs:
- `GET /api/intel/risk`: explainable, rules-based site prioritization using declared criticality and latest stored observation.
- `GET /api/intel/change`: observation lead queue with explicit baseline/verification limitations.
- `GET /api/intel/alerts`: persisted alert register.
- `POST /api/intel/alerts/{id}/acknowledge`: admin-token-protected acknowledgement with audit event.
- `GET /api/intel/agents`: bounded analyst-agent roles and safety boundaries.

Risk outputs are not validated predictions. Seeded geo records remain synthetic. The change queue does not claim change detection without comparable scenes from multiple dates. No autonomous scanning, exploitation, or external cyber actions are implemented. Production work still requires PostGIS, durable object storage, a real temporal raster pipeline, source provenance, authorization enforcement, and independent testing.
