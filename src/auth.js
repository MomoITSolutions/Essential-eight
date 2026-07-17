/* Entra ID sign-in via MSAL (SPA / auth code + PKCE).
   Configure in Azure App Service > Environment variables (build-time for Vite):
     VITE_ENTRA_CLIENT_ID  — App registration (SPA) client ID
     VITE_ENTRA_TENANT_ID  — Directory (tenant) ID
   Delegated Graph permissions to grant on the app registration:
     User.Read, Policy.Read.All, RoleManagement.Read.Directory, Directory.Read.All
   (Policy.Read.All and RoleManagement.Read.Directory need admin consent.) */

import { PublicClientApplication } from "@azure/msal-browser";

export const GRAPH_SCOPES = [
  "User.Read",
  "Policy.Read.All",
  "RoleManagement.Read.Directory",
  "Directory.Read.All",
];

const clientId = import.meta.env.VITE_ENTRA_CLIENT_ID || "";
const tenantId = import.meta.env.VITE_ENTRA_TENANT_ID || "organizations";

export const isAuthConfigured = () => Boolean(clientId);

const msal = new PublicClientApplication({
  auth: {
    clientId,
    authority: `https://login.microsoftonline.com/${tenantId}`,
    redirectUri: window.location.origin,
  },
  cache: { cacheLocation: "sessionStorage" },
});

let initPromise = null;
async function ensureInit() {
  if (!initPromise) initPromise = msal.initialize();
  await initPromise;
}

export function getAccount() {
  const accounts = msal.getAllAccounts();
  return accounts.length ? accounts[0] : null;
}

export async function signIn() {
  await ensureInit();
  const result = await msal.loginPopup({ scopes: GRAPH_SCOPES, prompt: "select_account" });
  return result.account;
}

export async function signOut() {
  await ensureInit();
  const account = getAccount();
  if (account) await msal.logoutPopup({ account });
}

export async function getToken() {
  await ensureInit();
  const account = getAccount();
  if (!account) throw new Error("Not signed in. Use 'Sign in with Microsoft' first.");
  try {
    const r = await msal.acquireTokenSilent({ scopes: GRAPH_SCOPES, account });
    return r.accessToken;
  } catch {
    const r = await msal.acquireTokenPopup({ scopes: GRAPH_SCOPES, account });
    return r.accessToken;
  }
}
