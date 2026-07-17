import React, { useState, useEffect, useMemo, useRef } from "react";
import { signIn, signOut, getAccount, isAuthConfigured } from "./auth";
import { autoCheckStrategy } from "./graphChecks";

/* ============================================================
   ESSENTIAL EIGHT CONSOLE
   Learn the ACSC Essential Eight (Nov 2023 maturity model),
   assess a Microsoft 365 tenancy (auto via Claude + M365
   connector where possible, manual where not), and keep
   baselines over time via persistent storage.
   ============================================================ */

const INK = "#101B17";
const INK_SOFT = "#2A3B35";
const PAPER = "#EDEFEA";
const PANEL = "#FFFFFF";
const LINE = "#D5DAD2";
const ACCENT = "#1C6E5C";
const ACCENT_SOFT = "#E3EFEA";

const ML = [
  { level: 0, tag: "ML0", name: "Maturity Level Zero", color: "#B3402E", soft: "#F6E4E0", desc: "Weaknesses in overall cyber security posture. Adversaries using common tradecraft can likely compromise systems." },
  { level: 1, tag: "ML1", name: "Maturity Level One", color: "#C07A1C", soft: "#F7ECDA", desc: "Mitigates adversaries using widely available tradecraft and commodity tooling, opportunistically targeting many victims." },
  { level: 2, tag: "ML2", name: "Maturity Level Two", color: "#6F8A3D", soft: "#ECF1E0", desc: "Mitigates adversaries with a modest step-up in capability who invest more time and effort in specific targets." },
  { level: 3, tag: "ML3", name: "Maturity Level Three", color: "#1C6E5C", soft: "#E3EFEA", desc: "Mitigates adversaries who are more adaptive, less reliant on public tooling, and willing to work for access to a specific target." },
];

const STRATEGIES = [
  {
    id: "patch-apps",
    num: "I",
    name: "Patch applications",
    short: "Patch apps",
    why: "Exploiting unpatched vulnerabilities in internet-facing services, browsers and productivity apps is one of the most common initial-access techniques. Patching speed is the control.",
    levels: {
      1: [
        "Automated asset discovery runs at least fortnightly so you know what you actually have.",
        "Vulnerability scanning: daily for internet-facing services; weekly for office suites, browsers and email clients.",
        "Internet-facing services: patch within 48 hours when a vendor rates a vulnerability critical or an exploit exists; otherwise within two weeks.",
        "Office suites, browsers, email clients: patch within two weeks.",
        "Remove internet-facing services and productivity apps the vendor no longer supports.",
      ],
      2: [
        "Everything in ML1, plus vulnerability scanning at least fortnightly for all other applications.",
        "Other applications: patch within two weeks when critical/exploited, otherwise within one month.",
      ],
      3: [
        "Other applications: patch within 48 hours when critical or exploited.",
        "Remove any application no longer supported by its vendor — not just internet-facing ones.",
      ],
    },
    graph: {
      reads: [
        "GET /deviceManagement/managedDevices — inventory and OS/app footprint from Intune",
        "GET /deviceAppManagement/mobileApps — deployed apps, supersedence for Win32 apps",
        "Microsoft Defender Vulnerability Management (security.microsoft.com) — exposure and patch age per app",
      ],
      improve: [
        "Use Intune Win32 app supersedence + Enterprise App Management to auto-update third-party apps.",
        "Turn on Defender Vulnerability Management and alert on internet-facing critical CVEs older than 48 hours.",
        "Report on app versions per device via Graph and retire anything end-of-life.",
      ],
    },
    auto: "partial",
  },
  {
    id: "patch-os",
    num: "II",
    name: "Patch operating systems",
    short: "Patch OS",
    why: "The same logic as patching applications, applied to Windows, macOS and network device firmware. Unsupported operating systems are an automatic maturity failure.",
    levels: {
      1: [
        "Vulnerability scanning: daily for internet-facing services' operating systems; fortnightly for workstations, servers and network devices.",
        "Internet-facing OS: patch within 48 hours for critical/exploited vulnerabilities, otherwise two weeks.",
        "Workstations, servers, network devices: patch within one month.",
        "Replace operating systems the vendor no longer supports.",
      ],
      2: [
        "Workstations, servers and network devices: patch within two weeks, or 48 hours when critical/exploited.",
        "Patch drivers and firmware on the same cadence.",
      ],
      3: [
        "Use the latest, or previous, release of operating systems.",
        "Drivers and firmware patched within 48 hours when critical or exploited.",
      ],
    },
    graph: {
      reads: [
        "GET /deviceManagement/managedDevices?$select=osVersion,complianceState — OS version spread",
        "GET /deviceManagement/deviceConfigurations — Windows Update rings / feature update policies",
        "Windows Update for Business reports (workbook + Graph windowsUpdates API) — patch latency",
      ],
      improve: [
        "Enforce Windows Update for Business rings with short deferrals and deadline + grace period.",
        "Set an Intune compliance policy on minimum OS version and gate access with Conditional Access.",
        "Use the Graph windowsUpdates (WUfB deployment service) API to expedite critical patches to 48-hour targets.",
      ],
    },
    auto: "partial",
  },
  {
    id: "mfa",
    num: "III",
    name: "Multi-factor authentication",
    short: "MFA",
    why: "Credential theft and phishing remain the cheapest way in. The Nov 2023 model raised the bar: 'something you have' is now the minimum second factor, and phishing-resistant MFA arrives at ML2.",
    levels: {
      1: [
        "MFA for all users signing in to your internet-facing services.",
        "MFA for third-party internet-facing services holding your sensitive data; offered for non-sensitive services.",
        "Factors must include something users have (token, authenticator, passkey) plus something they know or are — SMS/security questions alone don't cut it.",
      ],
      2: [
        "MFA for privileged users and for anyone accessing important data repositories.",
        "Phishing-resistant MFA (FIDO2 passkeys, smartcards, Windows Hello for Business) used where available.",
        "Successful and failed MFA events are centrally logged and monitored.",
      ],
      3: [
        "Phishing-resistant MFA mandated for users of internet-facing and important systems.",
        "MFA extends to authenticating to data repositories; event logs actively drive incident response.",
      ],
    },
    graph: {
      reads: [
        "GET /identity/conditionalAccess/policies — who is required to do MFA, and how",
        "GET /policies/authenticationMethodsPolicy — enabled methods (passkeys, Authenticator, SMS…)",
        "GET /reports/authenticationMethods/userRegistrationDetails — per-user registration and MFA capability",
      ],
      improve: [
        "Require an authentication strength of 'Phishing-resistant MFA' in Conditional Access for all admin roles.",
        "Disable SMS/voice as available methods; roll out passkeys or Windows Hello for Business.",
        "Block legacy authentication tenant-wide and monitor sign-in logs for MFA failures.",
      ],
    },
    auto: "good",
  },
  {
    id: "admin",
    num: "IV",
    name: "Restrict administrative privileges",
    short: "Admin privileges",
    why: "Privileged accounts are the keys to the kingdom. The model wants fewer of them, separated from daily-driver accounts, cut off from the internet, and time-boxed.",
    levels: {
      1: [
        "Requests for privileged access are validated when first requested.",
        "Privileged accounts (except explicitly authorised ones) are blocked from the internet, email and web browsing.",
        "Admins use separate privileged and unprivileged operating environments; privileged accounts can't log on to unprivileged environments and vice versa.",
      ],
      2: [
        "Privileged access is disabled after 45 days of inactivity and revalidated every 12 months.",
        "Admin activities happen via jump servers; credentials are long, unique, unpredictable and vaulted.",
        "Privileged access and account-management events are centrally logged.",
      ],
      3: [
        "Just-in-time administration — privileged access granted only when needed, for only what's needed.",
        "Secure Admin Workstations for privileged duties; memory integrity, LSA protection and Credential Guard enabled.",
        "Event logs are monitored and drive response to compromise indicators.",
      ],
    },
    graph: {
      reads: [
        "GET /directoryRoles + /roleManagement/directory/roleAssignments — standing privileged roles",
        "GET /roleManagement/directory/roleEligibilityScheduleInstances — PIM eligible vs permanent",
        "GET /identity/conditionalAccess/policies — policies scoped to admin roles",
      ],
      improve: [
        "Move Global Admins to PIM eligible assignments (JIT) and keep standing GAs to break-glass only.",
        "Use cloud-only, unlicensed (no mailbox) admin accounts, separate from users' daily accounts.",
        "Run access reviews on privileged roles every 12 months or less; alert on inactive privileged accounts.",
      ],
    },
    auto: "good",
  },
  {
    id: "appcontrol",
    num: "V",
    name: "Application control",
    short: "App control",
    why: "If unapproved executables simply can't run, most commodity malware is dead on arrival. This is usually the hardest of the eight to implement well — and the most effective.",
    levels: {
      1: [
        "Application control on workstations restricts execution of executables, libraries, scripts, installers, compiled HTML and control panel applets to an organisation-approved set — at minimum within user profiles and temporary folders.",
      ],
      2: [
        "Application control extends to internet-facing servers and applies everywhere, not just user-writable paths.",
        "Rules built on publisher certificates or hashes, not just paths; Microsoft's recommended application blocklist implemented.",
        "Rulesets validated annually; allowed and blocked execution events centrally logged.",
      ],
      3: [
        "Driver execution restricted to an approved set; Microsoft's recommended driver blocklist implemented.",
        "Execution event logs monitored for signs of compromise and actioned.",
      ],
    },
    graph: {
      reads: [
        "GET /deviceManagement/configurationPolicies — App Control for Business (WDAC) / AppLocker policies deployed via Intune",
        "GET /deviceManagement/deviceHealthScripts — remediations validating enforcement state",
        "Defender for Endpoint advanced hunting — blocked execution events",
      ],
      improve: [
        "Deploy App Control for Business via Intune in audit mode, review, then enforce; start with 'Signed & reputable' base policy.",
        "Add Microsoft's recommended block rules and driver block rules.",
        "Ship AppLocker/WDAC events to your SIEM (Sentinel) and review blocked executions.",
      ],
    },
    auto: "low",
  },
  {
    id: "macros",
    num: "VI",
    name: "Configure Microsoft Office macro settings",
    short: "Office macros",
    why: "Malicious macros in emailed documents remain a reliable phishing payload. The model's answer: nobody gets macros unless there's a demonstrated business need, and internet-sourced macros are blocked outright.",
    levels: {
      1: [
        "Macros disabled for users without a demonstrated business requirement.",
        "Macros in files originating from the internet are blocked.",
        "Macro antivirus scanning enabled; users cannot change macro settings themselves.",
      ],
      2: [
        "Only macros running from within a sandboxed environment, a Trusted Location, or digitally signed by a trusted publisher may execute.",
        "Users can't enable content on signed-but-untrusted macros; allowed/blocked macro events are centrally logged.",
      ],
      3: [
        "Only macros in Trusted Locations, or signed by trusted publishers, with publisher validation and change control on trusted lists.",
        "Macro event logs monitored for signs of compromise.",
      ],
    },
    graph: {
      reads: [
        "GET /deviceManagement/configurationPolicies — Settings Catalog policies for Office macro security (VBA settings)",
        "GET /deviceManagement/groupPolicyConfigurations — administrative template (ADMX) Office policies",
        "Office cloud policy service (config.office.com) — cloud policy state (not in Graph)",
      ],
      improve: [
        "Push 'Block macros from running in Office files from the Internet' for Word/Excel/PowerPoint via Intune Settings Catalog.",
        "Set macro notifications to 'disable without notification' for users with no business need, scoped by group.",
        "Prevent users changing macro settings; log macro runtime events via Defender ASR rules.",
      ],
    },
    auto: "partial",
  },
  {
    id: "hardening",
    num: "VII",
    name: "User application hardening",
    short: "App hardening",
    why: "Browsers, Office and PDF readers are the doors adversaries knock on. Hardening strips out the legacy features — Java in browsers, ads, child processes, OLE — that exploits depend on.",
    levels: {
      1: [
        "Internet Explorer 11 disabled or removed.",
        "Web browsers don't process Java or web advertisements from the internet.",
        "Users can't change browser security settings.",
      ],
      2: [
        "Browsers, Office and PDF software hardened using ASD or vendor guidance — whichever is most stringent.",
        "Office blocked from creating child processes, executable content and injecting into other processes; OLE packages blocked.",
        "PowerShell module, script block and transcription logging enabled; command-line process creation events centrally logged.",
      ],
      3: [
        ".NET Framework 3.5 (and below) and Windows PowerShell 2.0 removed or disabled.",
        "PowerShell configured to use Constrained Language Mode.",
        "Event logs monitored for signs of compromise.",
      ],
    },
    graph: {
      reads: [
        "GET /deviceManagement/templates + /intents — Intune security baselines (Windows, Edge, M365 Apps)",
        "GET /deviceManagement/configurationPolicies — ASR rules in Endpoint Security policies",
        "Defender for Endpoint — ASR rule report (audit vs block)",
      ],
      improve: [
        "Deploy the Microsoft 365 Apps and Edge security baselines from Intune.",
        "Enable ASR rules in block mode: Office child processes, executable content, process injection, PSExec/WMI.",
        "Turn on PowerShell script block + transcription logging via Settings Catalog and ship to Sentinel.",
      ],
    },
    auto: "partial",
  },
  {
    id: "backups",
    num: "VIII",
    name: "Regular backups",
    short: "Backups",
    why: "The recovery control. When ransomware lands anyway, the only question that matters is whether backups exist, are isolated from the attacker's privileges, and actually restore.",
    levels: {
      1: [
        "Backups of important data, software and configuration settings run per your business continuity plan and are retained in line with it.",
        "Restoration is tested as part of disaster recovery exercises.",
        "Unprivileged accounts can't access other accounts' backups, or modify/delete their own.",
      ],
      2: [
        "Privileged accounts (other than backup administrators) can't access other accounts' backups.",
        "Privileged accounts (other than backup administrators) are prevented from modifying or deleting backups.",
      ],
      3: [
        "Unprivileged and privileged accounts (other than backup break-glass) can't access any backups, including their own.",
        "Backups cannot be modified or deleted during their retention period — effective immutability.",
      ],
    },
    graph: {
      reads: [
        "GET /solutions/backupRestore — Microsoft 365 Backup (Exchange, SharePoint, OneDrive) policy state",
        "Third-party backup platforms (Veeam, AvePoint, Datto SaaS) — outside Graph; check their own APIs/portals",
        "Retention/immutability config in your backup product — manual evidence",
      ],
      improve: [
        "Stand up Microsoft 365 Backup or a third-party SaaS backup for Exchange/SharePoint/OneDrive — native retention isn't a backup.",
        "Restrict backup administration to a dedicated role and account; nobody else can modify or delete restore points.",
        "Schedule and document restore tests; keep evidence for assessment.",
      ],
    },
    auto: "low",
  },
];

const AUTO_LABEL = {
  good: { text: "Good auto coverage", note: "Identity data is well exposed to automated checks." },
  partial: { text: "Partial auto coverage", note: "Some signals automatable; policy detail usually needs eyes-on." },
  low: { text: "Mostly manual", note: "Little of this is visible to automated tenancy checks — expect manual evidence." },
};

/* ---------- storage helpers (browser localStorage) ----------
   Baselines persist per-browser. Swap these two functions for API calls
   (e.g. Azure Table Storage / Cosmos via an Express route) if you want
   baselines shared across devices or users. */
async function sGet(key) {
  try { const r = localStorage.getItem(key); return r ? JSON.parse(r) : null; }
  catch { return null; }
}
async function sSet(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); return true; }
  catch { return false; }
}

const emptyAssessment = () =>
  Object.fromEntries(STRATEGIES.map(s => [s.id, { level: null, source: null, notes: "", auto: null }]));

function overallLevel(assessment) {
  const levels = STRATEGIES.map(s => assessment[s.id]?.level);
  if (levels.some(l => l === null || l === undefined)) return null;
  return Math.min(...levels);
}

/* ---------- octagon radar (signature element) ---------- */
function Octagon({ assessment, size = 320, compare = null }) {
  const cx = size / 2, cy = size / 2;
  const maxR = size / 2 - 44;
  const angle = i => (Math.PI * 2 * i) / 8 - Math.PI / 2;
  const pt = (i, r) => [cx + r * Math.cos(angle(i)), cy + r * Math.sin(angle(i))];
  const ring = r => STRATEGIES.map((_, i) => pt(i, r).join(",")).join(" ");
  const levelR = l => (l === null || l === undefined) ? 0 : maxR * ((l + 0.35) / 3.35);
  const poly = a => STRATEGIES.map((s, i) => pt(i, levelR(a[s.id]?.level ?? null)).join(",")).join(" ");
  const anyData = STRATEGIES.some(s => assessment[s.id]?.level !== null && assessment[s.id]?.level !== undefined);
  return (
    <svg width="100%" viewBox={`0 0 ${size} ${size}`} role="img" aria-label="Octagon maturity radar">
      {[1, 2, 3].map(l => (
        <polygon key={l} points={ring(maxR * ((l + 0.35) / 3.35))} fill="none" stroke={LINE} strokeWidth="1" />
      ))}
      <polygon points={ring(maxR)} fill="none" stroke={INK_SOFT} strokeWidth="1.5" />
      {STRATEGIES.map((s, i) => {
        const [x2, y2] = pt(i, maxR);
        return <line key={s.id} x1={cx} y1={cy} x2={x2} y2={y2} stroke={LINE} strokeWidth="1" />;
      })}
      {compare && <polygon points={poly(compare)} fill="none" stroke="#8A9690" strokeWidth="1.5" strokeDasharray="4 4" />}
      {anyData && <polygon points={poly(assessment)} fill="rgba(28,110,92,0.16)" stroke={ACCENT} strokeWidth="2" strokeLinejoin="round" />}
      {STRATEGIES.map((s, i) => {
        const lvl = assessment[s.id]?.level;
        const [dx, dy] = pt(i, maxR + 24);
        const [px, py] = pt(i, levelR(lvl));
        const color = lvl === null || lvl === undefined ? "#9AA6A0" : ML[lvl].color;
        return (
          <g key={s.id}>
            {lvl !== null && lvl !== undefined && <circle cx={px} cy={py} r="4.5" fill={color} stroke={PANEL} strokeWidth="1.5" />}
            <text x={dx} y={dy - 4} textAnchor="middle" style={{ font: "600 10px 'IBM Plex Mono', monospace", fill: INK_SOFT }}>{s.short.toUpperCase()}</text>
            <text x={dx} y={dy + 9} textAnchor="middle" style={{ font: "700 10px 'IBM Plex Mono', monospace", fill: color }}>
              {lvl === null || lvl === undefined ? "—" : `ML${lvl}`}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

/* ---------- small UI atoms ---------- */
function Chip({ children, color = INK_SOFT, bg = "#E8EBE6" }) {
  return (
    <span style={{ font: "600 10.5px 'IBM Plex Mono', monospace", letterSpacing: "0.06em", color, background: bg, padding: "3px 8px", borderRadius: 3, whiteSpace: "nowrap" }}>
      {children}
    </span>
  );
}

function LevelBadge({ level, size = "md" }) {
  const m = level === null || level === undefined ? null : ML[level];
  const big = size === "lg";
  return (
    <span style={{
      display: "inline-flex", alignItems: "center", justifyContent: "center",
      font: `700 ${big ? 15 : 11.5}px 'IBM Plex Mono', monospace`, letterSpacing: "0.04em",
      color: m ? "#fff" : INK_SOFT, background: m ? m.color : "#DDE1DB",
      padding: big ? "6px 14px" : "3px 9px", borderRadius: 3,
    }}>
      {m ? m.tag : "N/A"}
    </span>
  );
}

function Btn({ children, onClick, kind = "primary", disabled, small }) {
  const styles = {
    primary: { background: ACCENT, color: "#fff", border: `1px solid ${ACCENT}` },
    ghost: { background: "transparent", color: INK, border: `1px solid ${LINE}` },
    ink: { background: INK, color: "#fff", border: `1px solid ${INK}` },
    danger: { background: "transparent", color: "#B3402E", border: "1px solid #E0C4BE" },
  }[kind];
  return (
    <button onClick={onClick} disabled={disabled} style={{
      ...styles, font: `600 ${small ? 12 : 13.5}px Archivo, sans-serif`,
      padding: small ? "6px 12px" : "9px 16px", borderRadius: 4, cursor: disabled ? "default" : "pointer",
      opacity: disabled ? 0.45 : 1, transition: "opacity .15s",
    }}>
      {children}
    </button>
  );
}

/* ============================================================ */
export default function EssentialEightConsole() {
  const [tab, setTab] = useState("overview");
  const [assessment, setAssessment] = useState(emptyAssessment());
  const [baselines, setBaselines] = useState([]);
  const [autoSave, setAutoSave] = useState(true);
  const [loaded, setLoaded] = useState(false);
  const [scanning, setScanning] = useState({});      // strategyId -> bool
  const [scanAllBusy, setScanAllBusy] = useState(false);
  const [openLearn, setOpenLearn] = useState(null);
  const [openAssess, setOpenAssess] = useState(null);
  const [toast, setToast] = useState(null);
  const [compareId, setCompareId] = useState(null);
  const [account, setAccount] = useState(null);
  const toastTimer = useRef(null);

  useEffect(() => { setAccount(getAccount()); }, []);

  async function handleSignIn() {
    try { setAccount(await signIn()); showToast("Signed in to Microsoft"); }
    catch (e) { showToast(`Sign-in failed: ${e.message || e}`); }
  }
  async function handleSignOut() {
    try { await signOut(); } finally { setAccount(null); }
  }

  const showToast = msg => {
    setToast(msg);
    clearTimeout(toastTimer.current);
    toastTimer.current = setTimeout(() => setToast(null), 3200);
  };

  /* load persisted state */
  useEffect(() => {
    (async () => {
      const [work, bl, prefs] = await Promise.all([sGet("e8:working"), sGet("e8:baselines"), sGet("e8:prefs")]);
      if (work) setAssessment({ ...emptyAssessment(), ...work });
      if (Array.isArray(bl)) setBaselines(bl);
      if (prefs && typeof prefs.autoSave === "boolean") setAutoSave(prefs.autoSave);
      setLoaded(true);
    })();
  }, []);

  /* persist working assessment */
  useEffect(() => { if (loaded) sSet("e8:working", assessment); }, [assessment, loaded]);
  useEffect(() => { if (loaded) sSet("e8:prefs", { autoSave }); }, [autoSave, loaded]);

  const overall = useMemo(() => overallLevel(assessment), [assessment]);
  const assessedCount = STRATEGIES.filter(s => assessment[s.id]?.level !== null && assessment[s.id]?.level !== undefined).length;

  const setLevel = (id, level, source) =>
    setAssessment(a => ({ ...a, [id]: { ...a[id], level, source } }));
  const setNotes = (id, notes) =>
    setAssessment(a => ({ ...a, [id]: { ...a[id], notes } }));

  async function saveBaseline(method) {
    const snapshot = {
      id: `bl_${Date.now()}`,
      savedAt: new Date().toISOString(),
      method,
      overall: overallLevel(assessment),
      levels: Object.fromEntries(STRATEGIES.map(s => [s.id, {
        level: assessment[s.id]?.level ?? null,
        source: assessment[s.id]?.source ?? null,
        notes: assessment[s.id]?.notes ?? "",
      }])),
    };
    const next = [snapshot, ...baselines].slice(0, 40);
    setBaselines(next);
    const ok = await sSet("e8:baselines", next);
    showToast(ok ? `Baseline saved (${method})` : "Baseline saved locally — storage write failed");
  }

  async function runScan(strategy) {
    setScanning(s => ({ ...s, [strategy.id]: true }));
    try {
      const result = await autoCheckStrategy(strategy);
      setAssessment(a => ({
        ...a,
        [strategy.id]: {
          ...a[strategy.id],
          auto: result,
          level: result.suggestedLevel !== null ? result.suggestedLevel : a[strategy.id].level,
          source: result.suggestedLevel !== null ? "auto" : a[strategy.id].source,
        },
      }));
      showToast(result.suggestedLevel !== null
        ? `${strategy.short}: auto-assessed ML${result.suggestedLevel}`
        : `${strategy.short}: needs manual review`);
    } catch (e) {
      setAssessment(a => ({
        ...a,
        [strategy.id]: { ...a[strategy.id], auto: { error: String(e.message || e), at: new Date().toISOString(), findings: [], recommendations: [], manualRequired: ["Automated check failed — assess this strategy manually."], checked: [], suggestedLevel: null, confidence: "low" } },
      }));
      showToast(`${strategy.short}: scan failed — set manually`);
    } finally {
      setScanning(s => ({ ...s, [strategy.id]: false }));
    }
  }

  async function runScanAll() {
    setScanAllBusy(true);
    for (const s of STRATEGIES) { await runScan(s); }
    setScanAllBusy(false);
    if (autoSave) await saveBaseline("automatic");
  }

  const compareBaseline = baselines.find(b => b.id === compareId) || null;
  const compareAssessment = compareBaseline
    ? Object.fromEntries(STRATEGIES.map(s => [s.id, { level: compareBaseline.levels[s.id]?.level ?? null }]))
    : null;

  const TabBtn = ({ id, label }) => (
    <button onClick={() => setTab(id)} style={{
      font: "600 13px Archivo, sans-serif", letterSpacing: "0.02em",
      padding: "10px 4px", background: "transparent", border: "none", cursor: "pointer",
      color: tab === id ? "#fff" : "#8FA39B",
      borderBottom: tab === id ? `2px solid ${ACCENT === "#1C6E5C" ? "#6FCDB6" : ACCENT}` : "2px solid transparent",
      whiteSpace: "nowrap",
    }}>
      {label}
    </button>
  );

  return (
    <div style={{ minHeight: "100vh", background: PAPER, color: INK, fontFamily: "Archivo, sans-serif" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Archivo:wght@400;500;600;700;800&family=IBM+Plex+Mono:wght@400;500;600;700&display=swap');
        * { box-sizing: border-box; }
        button:focus-visible, input:focus-visible, textarea:focus-visible, select:focus-visible { outline: 2px solid ${ACCENT}; outline-offset: 2px; }
        textarea, select { font-family: Archivo, sans-serif; }
        @media (prefers-reduced-motion: reduce) { * { animation: none !important; transition: none !important; } }
      `}</style>

      {/* ---------- header ---------- */}
      <header style={{ background: INK, color: "#fff", padding: "20px 20px 0" }}>
        <div style={{ maxWidth: 1060, margin: "0 auto" }}>
          <div style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
            <div>
              <div style={{ font: "600 11px 'IBM Plex Mono', monospace", letterSpacing: "0.14em", color: "#6FCDB6" }}>ACSC · NOVEMBER 2023 MATURITY MODEL</div>
              <h1 style={{ font: "800 clamp(24px, 5vw, 34px) Archivo, sans-serif", letterSpacing: "-0.01em", margin: "4px 0 2px" }}>Essential Eight Console</h1>
              <p style={{ font: "400 13px Archivo, sans-serif", color: "#AEBDB6", margin: "0 0 14px", maxWidth: 640 }}>
                Learn the model, measure your Microsoft 365 tenancy against it, and keep dated baselines as you climb the levels.
              </p>
            </div>
            <div style={{ textAlign: "right", paddingBottom: 8 }}>
              <div style={{ font: "600 10.5px 'IBM Plex Mono', monospace", letterSpacing: "0.1em", color: "#8FA39B" }}>OVERALL MATURITY</div>
              <div style={{ font: "800 30px 'IBM Plex Mono', monospace", color: overall === null ? "#8FA39B" : ML[overall].color === "#B3402E" ? "#E58C7C" : "#6FCDB6" }}>
                {overall === null ? "—" : `ML${overall}`}
              </div>
              <div style={{ font: "400 11px Archivo", color: "#8FA39B" }}>{assessedCount}/8 strategies assessed</div>
            </div>
          </div>
          <nav style={{ display: "flex", gap: 22, overflowX: "auto" }}>
            <TabBtn id="overview" label="Overview" />
            <TabBtn id="learn" label="Learn the model" />
            <TabBtn id="assess" label="Assess my tenancy" />
            <TabBtn id="baselines" label={`Baselines (${baselines.length})`} />
          </nav>
        </div>
      </header>

      <main style={{ maxWidth: 1060, margin: "0 auto", padding: "24px 20px 80px" }}>

        {/* ================= OVERVIEW ================= */}
        {tab === "overview" && (
          <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: 20 }}>
            <section style={{ background: PANEL, border: `1px solid ${LINE}`, borderRadius: 8, padding: 20 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
                <h2 style={{ font: "700 16px Archivo", margin: 0 }}>Your octagon</h2>
                {baselines.length > 0 && (
                  <select value={compareId || ""} onChange={e => setCompareId(e.target.value || null)}
                    style={{ font: "500 12px Archivo", border: `1px solid ${LINE}`, borderRadius: 4, padding: "5px 8px", background: "#fff", color: INK }}>
                    <option value="">No comparison</option>
                    {baselines.map(b => (
                      <option key={b.id} value={b.id}>vs {new Date(b.savedAt).toLocaleDateString()} ({b.method})</option>
                    ))}
                  </select>
                )}
              </div>
              <Octagon assessment={assessment} compare={compareAssessment} />
              <p style={{ font: "400 12px Archivo", color: INK_SOFT, margin: "4px 0 0" }}>
                Overall maturity is the <strong>lowest</strong> level across all eight — ASD's guidance is to reach the same level everywhere before moving up.
                {compareBaseline && " Dashed line shows the selected baseline."}
              </p>
            </section>

            <section style={{ display: "grid", gap: 14, alignContent: "start" }}>
              <div style={{ background: PANEL, border: `1px solid ${LINE}`, borderRadius: 8, padding: 20 }}>
                <h2 style={{ font: "700 16px Archivo", margin: "0 0 10px" }}>Strategy status</h2>
                <div style={{ display: "grid", gap: 6 }}>
                  {STRATEGIES.map(s => (
                    <button key={s.id} onClick={() => { setTab("assess"); setOpenAssess(s.id); }}
                      style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, background: "#FAFBF8", border: `1px solid ${LINE}`, borderRadius: 5, padding: "8px 12px", cursor: "pointer", textAlign: "left" }}>
                      <span style={{ font: "500 13px Archivo", color: INK }}>
                        <span style={{ font: "700 11px 'IBM Plex Mono', monospace", color: "#8A9690", marginRight: 8 }}>{s.num}</span>
                        {s.name}
                      </span>
                      <span style={{ display: "flex", gap: 6, alignItems: "center" }}>
                        {assessment[s.id]?.source && <Chip>{assessment[s.id].source === "auto" ? "AUTO" : "MANUAL"}</Chip>}
                        <LevelBadge level={assessment[s.id]?.level ?? null} />
                      </span>
                    </button>
                  ))}
                </div>
              </div>

              <div style={{ background: ACCENT_SOFT, border: `1px solid #BCD9CF`, borderRadius: 8, padding: 18 }}>
                <h3 style={{ font: "700 14px Archivo", margin: "0 0 6px", color: ACCENT }}>Getting started</h3>
                <ol style={{ margin: 0, paddingLeft: 18, font: "400 13px/1.55 Archivo", color: INK_SOFT }}>
                  <li>Read <strong>Learn the model</strong> to understand ML0–ML3 per strategy.</li>
                  <li>In <strong>Assess</strong>, run auto-checks against your tenancy, then set manual levels where automation can't see.</li>
                  <li>Save a <strong>baseline</strong> — automatically after a full scan, or manually any time — and compare as you improve.</li>
                </ol>
              </div>
            </section>
          </div>
        )}

        {/* ================= LEARN ================= */}
        {tab === "learn" && (
          <div style={{ display: "grid", gap: 20 }}>
            <section style={{ background: PANEL, border: `1px solid ${LINE}`, borderRadius: 8, padding: 20 }}>
              <h2 style={{ font: "700 18px Archivo", margin: "0 0 8px" }}>How the maturity model works</h2>
              <p style={{ font: "400 13.5px/1.6 Archivo", color: INK_SOFT, margin: "0 0 14px", maxWidth: 760 }}>
                The Essential Eight is ASD's set of eight baseline mitigation strategies for internet-connected enterprise IT. Each is assessed at one of four
                maturity levels, defined by the sophistication of the adversary tradecraft they defend against — not by how much effort you've spent.
                Pick a target level based on your risk profile, then bring <em>all eight</em> strategies to that level before climbing higher.
              </p>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 10 }}>
                {ML.map(m => (
                  <div key={m.level} style={{ background: m.soft, borderLeft: `4px solid ${m.color}`, borderRadius: 5, padding: "12px 14px" }}>
                    <div style={{ font: "700 12px 'IBM Plex Mono', monospace", color: m.color, letterSpacing: "0.06em" }}>{m.tag}</div>
                    <div style={{ font: "700 13.5px Archivo", margin: "2px 0 4px" }}>{m.name}</div>
                    <div style={{ font: "400 12px/1.5 Archivo", color: INK_SOFT }}>{m.desc}</div>
                  </div>
                ))}
              </div>
              <p style={{ font: "400 12px/1.55 Archivo", color: "#6B7A73", margin: "14px 0 0" }}>
                Current edition: November 2023 (adds 48-hour patching for critical vulnerabilities, "something you have" as the MFA floor, and phishing-resistant
                MFA from ML2). ASD is consulting during 2026 on a successor "Essentials" series — Essential Eight work remains the foundation. Summaries below are
                paraphrased; treat cyber.gov.au as the authoritative control text.
              </p>
            </section>

            {STRATEGIES.map(s => {
              const open = openLearn === s.id;
              return (
                <section key={s.id} style={{ background: PANEL, border: `1px solid ${LINE}`, borderRadius: 8, overflow: "hidden" }}>
                  <button onClick={() => setOpenLearn(open ? null : s.id)}
                    style={{ width: "100%", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, padding: "16px 20px", background: "transparent", border: "none", cursor: "pointer", textAlign: "left" }}>
                    <span style={{ display: "flex", alignItems: "baseline", gap: 12 }}>
                      <span style={{ font: "700 13px 'IBM Plex Mono', monospace", color: ACCENT }}>{s.num}</span>
                      <span style={{ font: "700 15.5px Archivo", color: INK }}>{s.name}</span>
                    </span>
                    <span style={{ font: "700 16px 'IBM Plex Mono', monospace", color: "#8A9690" }}>{open ? "–" : "+"}</span>
                  </button>
                  {open && (
                    <div style={{ padding: "0 20px 20px" }}>
                      <p style={{ font: "400 13.5px/1.6 Archivo", color: INK_SOFT, margin: "0 0 14px", maxWidth: 760 }}>{s.why}</p>
                      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(250px, 1fr))", gap: 12 }}>
                        {[1, 2, 3].map(l => (
                          <div key={l} style={{ background: "#FAFBF8", border: `1px solid ${LINE}`, borderTop: `3px solid ${ML[l].color}`, borderRadius: 5, padding: "12px 14px" }}>
                            <div style={{ font: "700 11.5px 'IBM Plex Mono', monospace", color: ML[l].color, letterSpacing: "0.06em", marginBottom: 8 }}>
                              {ML[l].tag}{l > 1 ? " — everything below, plus" : ""}
                            </div>
                            <ul style={{ margin: 0, paddingLeft: 16, font: "400 12.5px/1.55 Archivo", color: INK_SOFT }}>
                              {s.levels[l].map((item, i) => <li key={i} style={{ marginBottom: 5 }}>{item}</li>)}
                            </ul>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </section>
              );
            })}
          </div>
        )}

        {/* ================= ASSESS ================= */}
        {tab === "assess" && (
          <div style={{ display: "grid", gap: 20 }}>
            <section style={{ background: PANEL, border: `1px solid ${LINE}`, borderRadius: 8, padding: 20, display: "flex", flexWrap: "wrap", gap: 14, alignItems: "center", justifyContent: "space-between" }}>
              <div style={{ maxWidth: 560 }}>
                <h2 style={{ font: "700 18px Archivo", margin: "0 0 4px" }}>Assess your Microsoft 365 tenancy</h2>
                <p style={{ font: "400 13px/1.55 Archivo", color: INK_SOFT, margin: 0 }}>
                  Auto-checks query Microsoft Graph directly with your signed-in account (read-only scopes) and only report what they can verify.
                  Where Graph can't see (backup immutability, application control, on-prem controls), you'll get a manual checklist instead.
                </p>
                {!isAuthConfigured() && (
                  <p style={{ font: "600 12px Archivo", color: "#B3402E", margin: "8px 0 0" }}>
                    Entra app not configured — set VITE_ENTRA_CLIENT_ID and VITE_ENTRA_TENANT_ID, then rebuild. Manual assessment still works.
                  </p>
                )}
              </div>
              <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
                {account
                  ? <span style={{ font: "500 12px 'IBM Plex Mono', monospace", color: INK_SOFT }}>{account.username} <button onClick={handleSignOut} style={{ font: "600 12px Archivo", background: "none", border: "none", color: ACCENT, cursor: "pointer", textDecoration: "underline" }}>sign out</button></span>
                  : <Btn kind="ghost" small onClick={handleSignIn} disabled={!isAuthConfigured()}>Sign in with Microsoft</Btn>}
                <label style={{ font: "500 12.5px Archivo", color: INK_SOFT, display: "flex", gap: 7, alignItems: "center", cursor: "pointer" }}>
                  <input type="checkbox" checked={autoSave} onChange={e => setAutoSave(e.target.checked)} style={{ accentColor: ACCENT, width: 15, height: 15 }} />
                  Auto-save baseline after full scan
                </label>
                <Btn kind="ink" onClick={runScanAll} disabled={scanAllBusy || !account}>
                  {scanAllBusy ? "Scanning tenancy…" : "Run full auto-scan"}
                </Btn>
              </div>
            </section>

            {STRATEGIES.map(s => {
              const a = assessment[s.id];
              const open = openAssess === s.id;
              const busy = !!scanning[s.id];
              const cover = AUTO_LABEL[s.auto];
              return (
                <section key={s.id} style={{ background: PANEL, border: `1px solid ${LINE}`, borderRadius: 8, overflow: "hidden" }}>
                  <button onClick={() => setOpenAssess(open ? null : s.id)}
                    style={{ width: "100%", display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, padding: "14px 20px", background: "transparent", border: "none", cursor: "pointer", textAlign: "left", flexWrap: "wrap" }}>
                    <span style={{ display: "flex", alignItems: "baseline", gap: 12 }}>
                      <span style={{ font: "700 13px 'IBM Plex Mono', monospace", color: ACCENT }}>{s.num}</span>
                      <span style={{ font: "700 15px Archivo" }}>{s.name}</span>
                    </span>
                    <span style={{ display: "flex", gap: 8, alignItems: "center" }}>
                      {a?.source && <Chip>{a.source === "auto" ? "AUTO" : "MANUAL"}</Chip>}
                      <LevelBadge level={a?.level ?? null} />
                      <span style={{ font: "700 16px 'IBM Plex Mono', monospace", color: "#8A9690" }}>{open ? "–" : "+"}</span>
                    </span>
                  </button>

                  {open && (
                    <div style={{ padding: "0 20px 20px", display: "grid", gap: 16 }}>
                      {/* set level */}
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                        <span style={{ font: "600 11px 'IBM Plex Mono', monospace", letterSpacing: "0.08em", color: INK_SOFT }}>SET LEVEL</span>
                        {ML.map(m => (
                          <button key={m.level} onClick={() => setLevel(s.id, m.level, "manual")}
                            style={{
                              font: "700 12px 'IBM Plex Mono', monospace", padding: "6px 13px", borderRadius: 4, cursor: "pointer",
                              background: a?.level === m.level ? m.color : "#fff",
                              color: a?.level === m.level ? "#fff" : m.color,
                              border: `1.5px solid ${m.color}`,
                            }}>
                            {m.tag}
                          </button>
                        ))}
                        <Btn kind="primary" small onClick={() => runScan(s)} disabled={busy || scanAllBusy || !account}>
                          {busy ? "Checking tenant…" : "Auto-check via Graph"}
                        </Btn>
                        <Chip>{cover.text.toUpperCase()}</Chip>
                      </div>
                      <p style={{ font: "400 12px Archivo", color: "#6B7A73", margin: "-8px 0 0" }}>{cover.note}</p>

                      {/* auto result */}
                      {a?.auto && (
                        <div style={{ background: a.auto.error ? "#F6E4E0" : "#FAFBF8", border: `1px solid ${a.auto.error ? "#E0C4BE" : LINE}`, borderRadius: 6, padding: 14 }}>
                          <div style={{ display: "flex", justifyContent: "space-between", gap: 8, flexWrap: "wrap", marginBottom: 8 }}>
                            <span style={{ font: "700 12px 'IBM Plex Mono', monospace", letterSpacing: "0.06em", color: a.auto.error ? "#B3402E" : ACCENT }}>
                              {a.auto.error ? "AUTO-CHECK FAILED" : `AUTO-CHECK RESULT · CONFIDENCE ${String(a.auto.confidence).toUpperCase()}`}
                            </span>
                            <span style={{ font: "400 11px 'IBM Plex Mono', monospace", color: "#8A9690" }}>{new Date(a.auto.at).toLocaleString()}</span>
                          </div>
                          {a.auto.error && <p style={{ font: "400 12.5px Archivo", color: INK_SOFT, margin: "0 0 6px" }}>{a.auto.error}</p>}
                          {a.auto.findings?.length > 0 && (
                            <>
                              <div style={{ font: "600 11px 'IBM Plex Mono', monospace", color: INK_SOFT, margin: "6px 0 4px" }}>FINDINGS</div>
                              <ul style={{ margin: 0, paddingLeft: 16, font: "400 12.5px/1.55 Archivo", color: INK_SOFT }}>
                                {a.auto.findings.map((f, i) => <li key={i}>{f}</li>)}
                              </ul>
                            </>
                          )}
                          {a.auto.recommendations?.length > 0 && (
                            <>
                              <div style={{ font: "600 11px 'IBM Plex Mono', monospace", color: INK_SOFT, margin: "10px 0 4px" }}>RECOMMENDATIONS</div>
                              <ul style={{ margin: 0, paddingLeft: 16, font: "400 12.5px/1.55 Archivo", color: INK_SOFT }}>
                                {a.auto.recommendations.map((f, i) => <li key={i}>{f}</li>)}
                              </ul>
                            </>
                          )}
                          {a.auto.manualRequired?.length > 0 && (
                            <>
                              <div style={{ font: "600 11px 'IBM Plex Mono', monospace", color: "#C07A1C", margin: "10px 0 4px" }}>MANUAL VERIFICATION REQUIRED</div>
                              <ul style={{ margin: 0, paddingLeft: 16, font: "400 12.5px/1.55 Archivo", color: INK_SOFT }}>
                                {a.auto.manualRequired.map((f, i) => <li key={i}>{f}</li>)}
                              </ul>
                            </>
                          )}
                        </div>
                      )}

                      {/* graph guidance */}
                      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))", gap: 12 }}>
                        <div style={{ background: INK, borderRadius: 6, padding: 14 }}>
                          <div style={{ font: "600 11px 'IBM Plex Mono', monospace", letterSpacing: "0.08em", color: "#6FCDB6", marginBottom: 8 }}>WHERE TO LOOK · GRAPH & PORTALS</div>
                          <ul style={{ margin: 0, paddingLeft: 15, font: "400 12px/1.6 'IBM Plex Mono', monospace", color: "#C8D4CE", wordBreak: "break-word" }}>
                            {s.graph.reads.map((r, i) => <li key={i} style={{ marginBottom: 6 }}>{r}</li>)}
                          </ul>
                        </div>
                        <div style={{ background: ACCENT_SOFT, border: "1px solid #BCD9CF", borderRadius: 6, padding: 14 }}>
                          <div style={{ font: "600 11px 'IBM Plex Mono', monospace", letterSpacing: "0.08em", color: ACCENT, marginBottom: 8 }}>HOW TO IMPROVE THE TENANCY</div>
                          <ul style={{ margin: 0, paddingLeft: 15, font: "400 12.5px/1.6 Archivo", color: INK_SOFT }}>
                            {s.graph.improve.map((r, i) => <li key={i} style={{ marginBottom: 6 }}>{r}</li>)}
                          </ul>
                        </div>
                      </div>

                      {/* notes */}
                      <div>
                        <div style={{ font: "600 11px 'IBM Plex Mono', monospace", letterSpacing: "0.08em", color: INK_SOFT, marginBottom: 6 }}>EVIDENCE NOTES (SAVED WITH BASELINES)</div>
                        <textarea value={a?.notes || ""} onChange={e => setNotes(s.id, e.target.value)} rows={3}
                          placeholder="e.g. CA policy 'Require phishing-resistant MFA — admins' enforced 12 Jul; screenshots in SharePoint > Security > Evidence"
                          style={{ width: "100%", border: `1px solid ${LINE}`, borderRadius: 5, padding: 10, font: "400 13px/1.5 Archivo", color: INK, background: "#fff", resize: "vertical" }} />
                      </div>
                    </div>
                  )}
                </section>
              );
            })}

            <section style={{ background: PANEL, border: `1px solid ${LINE}`, borderRadius: 8, padding: 20, display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
              <div>
                <div style={{ font: "700 14px Archivo" }}>Snapshot this assessment</div>
                <div style={{ font: "400 12.5px Archivo", color: INK_SOFT }}>Saves all eight levels, sources and notes with a timestamp. Use manual save after eyes-on verification.</div>
              </div>
              <Btn onClick={() => saveBaseline("manual")}>Save baseline now</Btn>
            </section>
          </div>
        )}

        {/* ================= BASELINES ================= */}
        {tab === "baselines" && (
          <div style={{ display: "grid", gap: 16 }}>
            {baselines.length === 0 && (
              <section style={{ background: PANEL, border: `1px dashed ${LINE}`, borderRadius: 8, padding: 40, textAlign: "center" }}>
                <div style={{ font: "700 15px Archivo", marginBottom: 6 }}>No baselines yet</div>
                <p style={{ font: "400 13px Archivo", color: INK_SOFT, margin: "0 0 16px" }}>
                  Run a full auto-scan (with auto-save on) or set levels in Assess and choose "Save baseline now".
                </p>
                <Btn onClick={() => setTab("assess")}>Go to Assess</Btn>
              </section>
            )}

            {baselines.map((b, idx) => {
              const prev = baselines[idx + 1] || null;
              return (
                <section key={b.id} style={{ background: PANEL, border: `1px solid ${LINE}`, borderRadius: 8, padding: 18 }}>
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 10, flexWrap: "wrap", marginBottom: 12 }}>
                    <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
                      <LevelBadge level={b.overall} size="lg" />
                      <div>
                        <div style={{ font: "700 14px Archivo" }}>{new Date(b.savedAt).toLocaleString()}</div>
                        <div style={{ font: "500 11px 'IBM Plex Mono', monospace", color: "#8A9690", letterSpacing: "0.05em" }}>
                          {b.method === "automatic" ? "SAVED AUTOMATICALLY AFTER FULL SCAN" : "SAVED MANUALLY"}
                        </div>
                      </div>
                    </div>
                    <div style={{ display: "flex", gap: 8 }}>
                      <Btn kind="ghost" small onClick={() => {
                        setAssessment(a => {
                          const next = { ...a };
                          STRATEGIES.forEach(s => {
                            const bl = b.levels[s.id];
                            next[s.id] = { ...next[s.id], level: bl?.level ?? null, source: bl?.source ?? null, notes: bl?.notes ?? "" };
                          });
                          return next;
                        });
                        setTab("overview");
                        showToast("Baseline restored to working assessment");
                      }}>Restore</Btn>
                      <Btn kind="danger" small onClick={async () => {
                        const next = baselines.filter(x => x.id !== b.id);
                        setBaselines(next);
                        await sSet("e8:baselines", next);
                        if (compareId === b.id) setCompareId(null);
                        showToast("Baseline deleted");
                      }}>Delete</Btn>
                    </div>
                  </div>
                  <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(110px, 1fr))", gap: 6 }}>
                    {STRATEGIES.map(s => {
                      const cur = b.levels[s.id]?.level ?? null;
                      const was = prev ? (prev.levels[s.id]?.level ?? null) : null;
                      const delta = (cur !== null && was !== null) ? cur - was : null;
                      return (
                        <div key={s.id} style={{ background: "#FAFBF8", border: `1px solid ${LINE}`, borderRadius: 5, padding: "8px 10px" }}>
                          <div style={{ font: "600 10px 'IBM Plex Mono', monospace", color: "#8A9690", letterSpacing: "0.05em", marginBottom: 4 }}>{s.short.toUpperCase()}</div>
                          <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                            <LevelBadge level={cur} />
                            {delta !== null && delta !== 0 && (
                              <span style={{ font: "700 11px 'IBM Plex Mono', monospace", color: delta > 0 ? ACCENT : "#B3402E" }}>
                                {delta > 0 ? `▲${delta}` : `▼${Math.abs(delta)}`}
                              </span>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                  {prev && <div style={{ font: "400 11px Archivo", color: "#8A9690", marginTop: 8 }}>Deltas shown against the previous baseline ({new Date(prev.savedAt).toLocaleDateString()}).</div>}
                </section>
              );
            })}
          </div>
        )}
      </main>

      {/* toast */}
      {toast && (
        <div style={{
          position: "fixed", bottom: 22, left: "50%", transform: "translateX(-50%)",
          background: INK, color: "#fff", font: "500 13px Archivo", padding: "11px 18px",
          borderRadius: 6, boxShadow: "0 6px 24px rgba(16,27,23,0.35)", zIndex: 50, maxWidth: "90vw",
        }}>
          {toast}
        </div>
      )}
    </div>
  );
}
