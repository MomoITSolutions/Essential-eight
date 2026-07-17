# Essential Eight Console — Azure App Service (Node.js)

Learn the ACSC Essential Eight (Nov 2023 maturity model), assess a Microsoft 365
tenancy against it via Microsoft Graph, and keep dated baselines. React (Vite)
front end served by Express, designed for Azure App Service on Linux / Node 22.

## What changed vs the Claude.ai artifact

- Baseline storage now uses browser `localStorage` (per-browser). Swap `sGet`/`sSet`
  in `src/App.jsx` for API calls if you want shared storage (Cosmos/Table Storage).
- Auto-checks now call Microsoft Graph directly with the signed-in user's token
  (MSAL, read-only delegated scopes) instead of Claude + the M365 connector.
  MFA and Restrict Admin Privileges have real checks; the rest return manual
  checklists until you extend `src/graphChecks.js`.

## 1. Register the Entra app

1. Entra admin center → App registrations → **New registration**.
2. Name: `Essential Eight Console`. Supported accounts: single tenant.
3. Platform: **Single-page application (SPA)**. Redirect URIs:
   - `http://localhost:5173` (dev)
   - `https://<your-app>.azurewebsites.net` (prod)
4. API permissions → Microsoft Graph → **Delegated**:
   - `User.Read`
   - `Policy.Read.All`  (admin consent required)
   - `RoleManagement.Read.Directory`  (admin consent required)
   - `Directory.Read.All`  (admin consent required)
   Then **Grant admin consent**.
5. Note the **Application (client) ID** and **Directory (tenant) ID**.

Optional: add `DeviceManagementConfiguration.Read.All` if you extend
`graphChecks.js` to read Intune policies (patching, macros, hardening).

## 2. Run locally

```bash
npm install
VITE_ENTRA_CLIENT_ID=<client-id> VITE_ENTRA_TENANT_ID=<tenant-id> npm run dev
```

## 3. Deploy to Azure App Service

Vite bakes env vars at **build time**, so set them before/where the build runs.

```bash
az login
az webapp up --name <your-app> --resource-group <rg> --location australiaeast \
  --runtime "NODE:22-lts" --sku B1

az webapp config appsettings set --name <your-app> --resource-group <rg> --settings \
  SCM_DO_BUILD_DURING_DEPLOYMENT=true \
  VITE_ENTRA_CLIENT_ID=<client-id> \
  VITE_ENTRA_TENANT_ID=<tenant-id>
```

Redeploy after setting the app settings so Oryx rebuilds with them
(`az webapp up` again, or push via GitHub Actions). App Service runs
`npm start` → `server.js` serves `dist/`.

If you build in CI instead (recommended for repeatability): run `npm run build`
in the pipeline with the VITE_ vars, deploy the repo including `dist/`, and set
`SCM_DO_BUILD_DURING_DEPLOYMENT=false`.

## 4. Extend the auto-checks

`src/graphChecks.js` routes each strategy to a checker. Pattern:

```js
case "patch-os": return checkPatchOs(token);
```

Useful Graph reads per strategy are already listed inside the app on each
Assess card. Keep suggested levels conservative — only suggest a level the
evidence actually supports, and push the rest to `manualRequired`.

## Notes

- Overall maturity = the lowest level across the eight (per ASD guidance).
- Content reflects the November 2023 maturity model; ASD is consulting on a
  successor "Essentials" series in 2026. Treat cyber.gov.au as authoritative.
