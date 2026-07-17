/* Direct Microsoft Graph auto-checks for the Essential Eight console.
   Honest by design: levels are only suggested where Graph evidence supports
   a conservative call; everything else is returned as manual-verification
   items. Extend per-strategy checks as your Entra app gains permissions
   (e.g. DeviceManagementConfiguration.Read.All for Intune-backed checks). */

import { getToken } from "./auth";

async function g(path, token) {
  const res = await fetch(`https://graph.microsoft.com/v1.0${path}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    throw new Error(`Graph ${res.status} on ${path}${body ? ` — ${body.slice(0, 140)}` : ""}`);
  }
  return res.json();
}

const now = () => new Date().toISOString();

function manualOnly(strategy, extraFindings = []) {
  return {
    checked: [],
    findings: extraFindings,
    suggestedLevel: null,
    confidence: "low",
    recommendations: [],
    manualRequired: [
      `Automated Graph checks aren't wired up for "${strategy.name}" yet — verify manually via:`,
      ...strategy.graph.reads,
    ],
    at: now(),
  };
}

async function checkMfa(token) {
  const checked = [];
  const findings = [];
  const recommendations = [];
  const manualRequired = [];
  let suggestedLevel = null;
  let confidence = "low";

  // Enabled authentication methods
  try {
    const amp = await g("/policies/authenticationMethodsPolicy", token);
    checked.push("GET /policies/authenticationMethodsPolicy");
    const configs = amp.authenticationMethodConfigurations || [];
    const enabled = configs.filter(c => c.state === "enabled").map(c => c.id);
    findings.push(`Enabled authentication methods: ${enabled.length ? enabled.join(", ") : "none reported"}.`);
    const weak = enabled.filter(m => ["Sms", "Voice"].includes(m));
    const strong = enabled.filter(m => ["Fido2", "X509Certificate", "WindowsHelloForBusiness"].includes(m));
    if (weak.length) {
      findings.push(`Weaker factors still enabled: ${weak.join(", ")}.`);
      recommendations.push("Disable SMS/voice as authentication methods once users are migrated to Authenticator or passkeys.");
    }
    if (strong.length) findings.push(`Phishing-resistant methods available: ${strong.join(", ")}.`);
    else recommendations.push("Enable FIDO2 passkeys or Windows Hello for Business to open the path to ML2 phishing-resistant MFA.");
  } catch (e) {
    manualRequired.push(`Couldn't read authentication methods policy (${e.message}). Check Entra > Authentication methods manually.`);
  }

  // Conditional Access policies
  try {
    const ca = await g("/identity/conditionalAccess/policies", token);
    checked.push("GET /identity/conditionalAccess/policies");
    const policies = ca.value || [];
    const enabledPolicies = policies.filter(p => p.state === "enabled");
    const mfaPolicies = enabledPolicies.filter(p =>
      (p.grantControls?.builtInControls || []).includes("mfa") || p.grantControls?.authenticationStrength
    );
    const allUsersMfa = mfaPolicies.some(p => (p.conditions?.users?.includeUsers || []).includes("All"));
    const strengthPolicies = enabledPolicies.filter(p => p.grantControls?.authenticationStrength);
    findings.push(`${enabledPolicies.length} enabled Conditional Access policies; ${mfaPolicies.length} require MFA.`);
    if (allUsersMfa) {
      findings.push("At least one enabled policy requires MFA for All users.");
      suggestedLevel = 1;
      confidence = "medium";
    } else {
      recommendations.push("Add a Conditional Access policy requiring MFA for All users (with break-glass exclusions) to meet the ML1 floor.");
      suggestedLevel = 0;
      confidence = "medium";
    }
    if (strengthPolicies.length) findings.push(`${strengthPolicies.length} policies use authentication strengths — check whether admins are held to phishing-resistant strength (ML2 signal).`);
    else recommendations.push("Create a policy requiring the 'Phishing-resistant MFA' authentication strength for all admin roles (ML2).");
  } catch (e) {
    manualRequired.push(`Couldn't read Conditional Access policies (${e.message}). Requires Policy.Read.All with admin consent.`);
  }

  manualRequired.push(
    "ML1 also covers third-party internet-facing services holding your data (RMM, PSA, backup portals) — verify MFA there manually.",
    "ML2+ requires MFA event logging/monitoring — confirm sign-in logs flow to your SIEM."
  );
  return { checked, findings, suggestedLevel, confidence, recommendations, manualRequired, at: now() };
}

async function checkAdmin(token) {
  const checked = [];
  const findings = [];
  const recommendations = [];
  const manualRequired = [];

  try {
    const roles = await g("/directoryRoles", token);
    checked.push("GET /directoryRoles");
    const ga = (roles.value || []).find(r => r.displayName === "Global Administrator");
    if (ga) {
      const members = await g(`/directoryRoles/${ga.id}/members?$select=displayName,userPrincipalName`, token);
      checked.push(`GET /directoryRoles/{Global Administrator}/members`);
      const count = (members.value || []).length;
      findings.push(`${count} account(s) hold standing Global Administrator.`);
      if (count > 5) recommendations.push("Reduce standing Global Admins — Microsoft's guidance is fewer than five, with the rest moved to PIM-eligible or lesser roles.");
      const cloudOnlyHint = (members.value || []).filter(m => /#EXT#|admin|brk|glass/i.test(m.userPrincipalName || ""));
      if (cloudOnlyHint.length === 0) manualRequired.push("Verify admin accounts are separate, cloud-only accounts (not users' daily-driver identities) — naming didn't make this obvious.");
    }
  } catch (e) {
    manualRequired.push(`Couldn't enumerate directory roles (${e.message}).`);
  }

  try {
    const pim = await g("/roleManagement/directory/roleEligibilityScheduleInstances?$top=1", token);
    checked.push("GET /roleManagement/directory/roleEligibilityScheduleInstances");
    const hasPim = (pim.value || []).length > 0;
    findings.push(hasPim
      ? "PIM eligible role assignments detected — just-in-time administration is in use (strong ML3 signal for this control)."
      : "No PIM eligible assignments found — privileged access appears to be standing, not just-in-time.");
    if (!hasPim) recommendations.push("Adopt Entra PIM: make privileged roles eligible with activation approval and time limits (JIT admin, required at ML3).");
  } catch (e) {
    manualRequired.push(`Couldn't read PIM eligibility (${e.message}) — PIM requires Entra ID P2.`);
  }

  manualRequired.push(
    "Confirm privileged accounts are blocked from internet browsing and email (unlicensed admin accounts, CA policy blocks).",
    "Confirm separate privileged/unprivileged operating environments, and jump servers or SAWs for ML2/3.",
    "Confirm privileged access is revalidated (access reviews) and disabled after 45 days inactivity for ML2."
  );

  // Deliberately no suggested level: separation and environment controls can't be seen from Graph.
  return { checked, findings, suggestedLevel: null, confidence: "low", recommendations, manualRequired, at: now() };
}

export async function autoCheckStrategy(strategy) {
  const token = await getToken();
  switch (strategy.id) {
    case "mfa": return checkMfa(token);
    case "admin": return checkAdmin(token);
    default: return manualOnly(strategy);
  }
}
