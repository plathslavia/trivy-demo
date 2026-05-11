import { useState, useEffect, useRef, useCallback } from "react";

const VULN_DATA = [
  { id: "CVE-2020-1967", pkg: "openssl", type: "OS", installed: "1.1.1d-r3", fixed: "1.1.1g-r0", severity: "CRITICAL", title: "Segmentation fault in SSL_check_chain causes DoS", cvss: 7.5 },
  { id: "CVE-2021-44906", pkg: "minimist", type: "npm", installed: "1.2.5", fixed: "1.2.6", severity: "CRITICAL", title: "Prototype Pollution via constructor properties", cvss: 9.8 },
  { id: "CVE-2021-3807", pkg: "ansi-regex", type: "npm", installed: "3.0.0", fixed: "6.0.1", severity: "CRITICAL", title: "Inefficient Regular Expression Complexity (ReDoS)", cvss: 7.5 },
  { id: "CVE-2022-24999", pkg: "qs", type: "npm", installed: "6.5.2", fixed: "6.5.3", severity: "CRITICAL", title: "Prototype Pollution via parsed properties", cvss: 7.5 },
  { id: "CVE-2023-44270", pkg: "postcss", type: "npm", installed: "7.0.36", fixed: "8.4.31", severity: "CRITICAL", title: "Line return parsing inconsistency", cvss: 7.5 },
  { id: "CVE-2021-32804", pkg: "tar", type: "npm", installed: "6.1.1", fixed: "6.1.7", severity: "HIGH", title: "Arbitrary File Creation/Overwrite via symlink", cvss: 8.1 },
  { id: "CVE-2021-23337", pkg: "lodash", type: "npm", installed: "4.17.15", fixed: "4.17.21", severity: "HIGH", title: "Command Injection via template function", cvss: 7.2 },
  { id: "CVE-2021-3749", pkg: "axios", type: "npm", installed: "0.21.1", fixed: "0.21.2", severity: "HIGH", title: "Inefficient Regular Expression Complexity", cvss: 7.5 },
  { id: "CVE-2022-0778", pkg: "openssl", type: "OS", installed: "1.1.1d-r3", fixed: "1.1.1n-r0", severity: "HIGH", title: "Infinite loop in BN_mod_sqrt() reachable via crafted cert", cvss: 7.5 },
  { id: "CVE-2021-23362", pkg: "hosted-git-info", type: "npm", installed: "2.8.8", fixed: "2.8.9", severity: "HIGH", title: "Regular Expression DoS via shortcut URLs", cvss: 7.5 },
  { id: "CVE-2021-3803", pkg: "nth-check", type: "npm", installed: "1.0.2", fixed: "2.0.1", severity: "HIGH", title: "Inefficient Regular Expression Complexity", cvss: 7.5 },
  { id: "CVE-2022-25883", pkg: "semver", type: "npm", installed: "5.7.1", fixed: "5.7.2", severity: "HIGH", title: "ReDoS via long semver version strings", cvss: 7.5 },
  { id: "CVE-2022-0155", pkg: "follow-redirects", type: "npm", installed: "1.14.4", fixed: "1.14.7", severity: "MEDIUM", title: "Exposure of Sensitive Information to third party", cvss: 6.5 },
  { id: "CVE-2022-0536", pkg: "follow-redirects", type: "npm", installed: "1.14.4", fixed: "1.14.8", severity: "MEDIUM", title: "Exposure of Authorization header to untrusted host", cvss: 5.9 },
  { id: "CVE-2021-44532", pkg: "nodejs", type: "OS", installed: "12.22.6", fixed: "12.22.9", severity: "MEDIUM", title: "Certificate Subject Alternative Name bypass", cvss: 5.3 },
  { id: "CVE-2022-21824", pkg: "nodejs", type: "OS", installed: "12.22.6", fixed: "12.22.10", severity: "MEDIUM", title: "Prototype pollution via console.table", cvss: 5.3 },
  { id: "CVE-2021-3672", pkg: "c-ares", type: "OS", installed: "1.15.0-r0", fixed: "1.17.2-r0", severity: "MEDIUM", title: "Missing input validation on hostnames", cvss: 5.6 },
  { id: "CVE-2021-22959", pkg: "llhttp", type: "OS", installed: "2.1.3", fixed: "2.1.4", severity: "MEDIUM", title: "HTTP Request Smuggling via spaces in headers", cvss: 6.5 },
  { id: "CVE-2020-28469", pkg: "glob-parent", type: "npm", installed: "3.1.0", fixed: "5.1.2", severity: "LOW", title: "Regular Expression Denial of Service", cvss: 3.7 },
  { id: "CVE-2021-27290", pkg: "ssri", type: "npm", installed: "6.0.1", fixed: "8.0.1", severity: "LOW", title: "ReDoS via malicious SRI string", cvss: 3.7 },
];

const severityColor = { CRITICAL: "#ef4444", HIGH: "#f59e0b", MEDIUM: "#3b82f6", LOW: "#94a3b8" };
const severityBg = { CRITICAL: "rgba(239,68,68,0.12)", HIGH: "rgba(245,158,11,0.12)", MEDIUM: "rgba(59,130,246,0.1)", LOW: "rgba(148,163,184,0.08)" };

const INSTALL_LINES = [
  { text: "PS C:\\Users\\Estudiante> # Opción 1: Instalar con Chocolatey", type: "comment" },
  { text: "PS C:\\Users\\Estudiante> choco install trivy -y", type: "cmd" },
  { text: "Chocolatey v2.4.1", type: "info" },
  { text: "Installing the following packages:", type: "info" },
  { text: "trivy", type: "info" },
  { text: "Downloading package 'trivy.0.70.0'...", type: "info" },
  { text: "Download of trivy 0.70.0 (42.8 MB) completed.", type: "info" },
  { text: "Installing trivy...", type: "info" },
  { text: "trivy v0.70.0 [Approved]", type: "success" },
  { text: "trivy package files install completed.", type: "success" },
  { text: "", type: "blank" },
  { text: "Chocolatey installed 1/1 packages.", type: "success" },
  { text: " See the log for details (C:\\ProgramData\\chocolatey\\logs\\chocolatey.log).", type: "info" },
  { text: "", type: "blank" },
  { text: "PS C:\\Users\\Estudiante> # Verificar instalación", type: "comment" },
  { text: "PS C:\\Users\\Estudiante> trivy --version", type: "cmd" },
  { text: "Version: 0.70.0", type: "info" },
  { text: "Vulnerability DB:", type: "info" },
  { text: "  Version: 2  |  Type: Full", type: "info" },
  { text: "  UpdatedAt: 2026-05-04 08:15:32", type: "info" },
  { text: "  NextUpdate: 2026-05-05 08:15:32", type: "info" },
  { text: "", type: "blank" },
  { text: "[OK] Trivy instalado correctamente en Windows", type: "success" },
];

const DOCKER_INSTALL_LINES = [
  { text: "PS C:\\Users\\Estudiante> # Opción 2: Usar con Docker Desktop (si ya lo tienes)", type: "comment" },
  { text: "PS C:\\Users\\Estudiante> docker pull aquasec/trivy:latest", type: "cmd" },
  { text: "latest: Pulling from aquasec/trivy", type: "info" },
  { text: "a2318d6c47ec: Pull complete", type: "info" },
  { text: "b1c2e1d8e00a: Pull complete", type: "info" },
  { text: "Digest: sha256:9a5f8c2b...a7d1e3f4", type: "info" },
  { text: "Status: Downloaded newer image for aquasec/trivy:latest", type: "success" },
  { text: "", type: "blank" },
  { text: "PS C:\\Users\\Estudiante> # Escanear usando Docker", type: "comment" },
  { text: "PS C:\\Users\\Estudiante> docker run --rm aquasec/trivy image bkimminich/juice-shop", type: "cmd" },
  { text: "2026-05-04T15:23:45.127Z  INFO  Downloading DB...", type: "info" },
  { text: "2026-05-04T15:23:48.441Z  INFO  DB updated successfully", type: "success" },
  { text: "", type: "blank" },
  { text: "[OK] Trivy funciona correctamente vía Docker", type: "success" },
];

function buildScanLines(vulns) {
  const lines = [
    { text: "PS C:\\Users\\Estudiante> trivy image bkimminich/juice-shop:latest", type: "cmd" },
    { text: "", type: "blank" },
    { text: "2026-05-04T10:23:45.127-0500  INFO  Need to update DB", type: "info" },
    { text: "2026-05-04T10:23:45.128-0500  INFO  Downloading vulnerability DB...", type: "info" },
    { text: "42.8 MB / 42.8 MB [============================] 100.00% 12.5 MB/s", type: "progress" },
    { text: "2026-05-04T10:23:48.441-0500  INFO  DB updated successfully", type: "success" },
    { text: "2026-05-04T10:23:48.503-0500  INFO  Detected OS: alpine 3.16.3", type: "info" },
    { text: "2026-05-04T10:23:48.504-0500  INFO  Detecting Alpine vulnerabilities...", type: "info" },
    { text: "2026-05-04T10:23:48.510-0500  INFO  Number of language-specific files: 1", type: "info" },
    { text: "2026-05-04T10:23:48.511-0500  INFO  Detecting npm vulnerabilities...", type: "info" },
    { text: "", type: "blank" },
    { text: "bkimminich/juice-shop:latest (alpine 3.16.3)", type: "header" },
    { text: "═══════════════════════════════════════════════════════════", type: "divider" },
    { text: `Total: ${vulns.length} (CRITICAL: ${vulns.filter(v=>v.severity==="CRITICAL").length}, HIGH: ${vulns.filter(v=>v.severity==="HIGH").length}, MEDIUM: ${vulns.filter(v=>v.severity==="MEDIUM").length}, LOW: ${vulns.filter(v=>v.severity==="LOW").length})`, type: "summary" },
    { text: "", type: "blank" },
    { text: "┌──────────────────┬─────────────────┬──────────┬───────────┬───────────┐", type: "table" },
    { text: "│   CVE            │ Package         │ Severity │ Installed │ Fixed     │", type: "table-header" },
    { text: "├──────────────────┼─────────────────┼──────────┼───────────┼───────────┤", type: "table" },
  ];
  vulns.forEach(v => {
    lines.push({
      text: `│ ${v.id.padEnd(17)}│ ${v.pkg.padEnd(16)}│ ${v.severity.padEnd(9)}│ ${v.installed.padEnd(10)}│ ${v.fixed.padEnd(10)}│`,
      type: "vuln-row", severity: v.severity
    });
  });
  lines.push({ text: "└──────────────────┴─────────────────┴──────────┴───────────┴───────────┘", type: "table" });
  lines.push({ text: "", type: "blank" });
  lines.push({ text: `[OK] Scan completed: ${vulns.length} vulnerabilities found`, type: "success" });
  return lines;
}

const FILTER_LINES = [
  { text: "PS C:\\Users\\Estudiante> # Filtrar solo CRITICAL y HIGH", type: "comment" },
  { text: "PS C:\\Users\\Estudiante> trivy image --severity HIGH,CRITICAL bkimminich/juice-shop", type: "cmd" },
  { text: "", type: "blank" },
  { text: "2026-05-04T10:26:01.003-0500  INFO  Using cached DB", type: "info" },
  { text: "2026-05-04T10:26:01.155-0500  INFO  Filtering by severity: HIGH, CRITICAL", type: "info" },
  { text: "", type: "blank" },
  { text: "bkimminich/juice-shop:latest (alpine 3.16.3)", type: "header" },
  { text: "═══════════════════════════════════════════════════════════", type: "divider" },
  { text: "Total: 12 (CRITICAL: 5, HIGH: 7)", type: "summary" },
  { text: "", type: "blank" },
  { text: "[OK] Solo se muestran vulnerabilidades de alto impacto", type: "success" },
  { text: "", type: "blank" },
  { text: "PS C:\\Users\\Estudiante> # Exportar reporte en JSON", type: "comment" },
  { text: "PS C:\\Users\\Estudiante> trivy image --format json -o C:\\Users\\Estudiante\\Desktop\\results.json bkimminich/juice-shop", type: "cmd" },
  { text: "", type: "blank" },
  { text: "2026-05-04T10:27:15.221-0500  INFO  Report saved", type: "info" },
  { text: "[OK] Reporte guardado en C:\\Users\\Estudiante\\Desktop\\results.json", type: "success" },
  { text: "", type: "blank" },
  { text: "PS C:\\Users\\Estudiante> # Generar SBOM en CycloneDX", type: "comment" },
  { text: "PS C:\\Users\\Estudiante> trivy image --format cyclonedx -o C:\\Users\\Estudiante\\Desktop\\sbom.json bkimminich/juice-shop", type: "cmd" },
  { text: "", type: "blank" },
  { text: "2026-05-04T10:28:02.891-0500  INFO  Found 847 components", type: "info" },
  { text: "[OK] SBOM guardado: 847 componentes en formato CycloneDX", type: "success" },
];

function Terminal({ lines, speed = 35, onComplete, title = "PowerShell" }) {
  const [visibleLines, setVisibleLines] = useState([]);
  const [currentIdx, setCurrentIdx] = useState(0);
  const [currentChar, setCurrentChar] = useState(0);
  const ref = useRef(null);
  const done = useRef(false);

  useEffect(() => {
    setVisibleLines([]); setCurrentIdx(0); setCurrentChar(0); done.current = false;
  }, [lines]);

  useEffect(() => {
    if (currentIdx >= lines.length) {
      if (!done.current) { done.current = true; onComplete?.(); }
      return;
    }
    const line = lines[currentIdx];
    if (line.type === "blank" || line.type === "divider" || line.type === "table") {
      const t = setTimeout(() => {
        setVisibleLines(p => [...p, line]);
        setCurrentIdx(i => i + 1); setCurrentChar(0);
      }, 30);
      return () => clearTimeout(t);
    }
    if (line.type === "cmd") {
      if (currentChar <= line.text.length) {
        const t = setTimeout(() => {
          setVisibleLines(p => {
            const copy = [...p];
            const partial = { ...line, text: line.text.slice(0, currentChar) };
            if (copy.length > 0 && copy[copy.length - 1]?.partial) copy[copy.length - 1] = { ...partial, partial: true };
            else copy.push({ ...partial, partial: true });
            return copy;
          });
          setCurrentChar(c => c + 1);
        }, 30);
        return () => clearTimeout(t);
      } else {
        setVisibleLines(p => { const copy = [...p]; copy[copy.length - 1] = { ...line, partial: false }; return copy; });
        const t = setTimeout(() => { setCurrentIdx(i => i + 1); setCurrentChar(0); }, 350);
        return () => clearTimeout(t);
      }
    }
    const t = setTimeout(() => {
      setVisibleLines(p => [...p, line]);
      setCurrentIdx(i => i + 1); setCurrentChar(0);
    }, line.type === "progress" ? 900 : line.type === "success" ? 200 : speed);
    return () => clearTimeout(t);
  }, [currentIdx, currentChar, lines, speed, onComplete]);

  useEffect(() => {
    if (ref.current) ref.current.scrollTop = ref.current.scrollHeight;
  }, [visibleLines]);

  const getColor = (line) => {
    if (line.type === "cmd") return "#56b6c2";
    if (line.type === "comment") return "#5c6370";
    if (line.type === "success") return "#98c379";
    if (line.type === "info") return "#abb2bf";
    if (line.type === "header") return "#e5c07b";
    if (line.type === "divider" || line.type === "table") return "#4b5263";
    if (line.type === "table-header") return "#c8ccd4";
    if (line.type === "summary") return "#e06c75";
    if (line.type === "json") return "#c678dd";
    if (line.type === "progress") return "#98c379";
    if (line.type === "vuln-row") return severityColor[line.severity] || "#abb2bf";
    return "#abb2bf";
  };

  return (
    <div style={{
      background: "#012456", borderRadius: "0 0 10px 10px", padding: "14px 18px",
      fontFamily: "'Cascadia Code', 'JetBrains Mono', 'Consolas', monospace",
      fontSize: 12.5, lineHeight: 1.7, overflowY: "auto", maxHeight: 420,
      border: "1px solid #1a3a6b", borderTop: "none"
    }} ref={ref}>
      {visibleLines.map((line, i) => (
        <div key={i} style={{
          color: getColor(line), whiteSpace: "pre", fontWeight: line.type === "cmd" || line.type === "summary" || line.type === "header" ? 600 : 400,
          minHeight: 20, fontStyle: line.type === "comment" ? "italic" : "normal"
        }}>
          {line.text}
          {line.partial && <span style={{ animation: "blink 1s step-end infinite", borderLeft: "2px solid #56b6c2" }}>&nbsp;</span>}
        </div>
      ))}
      {currentIdx < lines.length && visibleLines.length > 0 && !visibleLines[visibleLines.length - 1]?.partial && (
        <div style={{ color: "#56b6c2" }}><span style={{ animation: "blink 1s step-end infinite", borderLeft: "2px solid #56b6c2" }}>&nbsp;</span></div>
      )}
    </div>
  );
}

function WinTermHeader({ title }) {
  return (
    <div style={{
      background: "#0c0c0c", borderRadius: "10px 10px 0 0", padding: "8px 14px",
      display: "flex", alignItems: "center", justifyContent: "space-between",
      borderBottom: "1px solid #1a3a6b"
    }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <div style={{ display: "flex", gap: 6 }}>
          <span style={{ fontSize: 10, color: "#666" }}>⚡</span>
        </div>
        <span style={{ color: "#ccc", fontSize: 12, fontFamily: "'Segoe UI', sans-serif" }}>
          Windows PowerShell — {title}
        </span>
      </div>
      <div style={{ display: "flex", gap: 12 }}>
        <span style={{ color: "#666", fontSize: 13, cursor: "default" }}>─</span>
        <span style={{ color: "#666", fontSize: 13, cursor: "default" }}>□</span>
        <span style={{ color: "#666", fontSize: 13, cursor: "default" }}>✕</span>
      </div>
    </div>
  );
}

function SeverityBadge({ severity }) {
  return (
    <span style={{
      background: severityBg[severity], color: severityColor[severity],
      padding: "3px 10px", borderRadius: 6, fontSize: 11, fontWeight: 700,
      letterSpacing: 0.5, border: `1px solid ${severityColor[severity]}30`
    }}>{severity}</span>
  );
}

function DashboardView() {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  VULN_DATA.forEach(v => counts[v.severity]++);
  const total = VULN_DATA.length;
  const [filter, setFilter] = useState("ALL");
  const filtered = filter === "ALL" ? VULN_DATA : VULN_DATA.filter(v => v.severity === filter);
  const [expanded, setExpanded] = useState(null);
  const maxCount = Math.max(...Object.values(counts));

  return (
    <div style={{ padding: "0 4px" }}>
      {/* Severity bar chart */}
      <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 10, marginBottom: 20 }}>
        {Object.entries(counts).map(([sev, count]) => (
          <button key={sev} onClick={() => setFilter(filter === sev ? "ALL" : sev)} style={{
            background: filter === sev ? severityColor[sev] + "18" : "#0f172a",
            border: `1.5px solid ${filter === sev ? severityColor[sev] : "#1e293b"}`,
            borderRadius: 12, padding: "14px 10px", cursor: "pointer", transition: "all .2s", textAlign: "center"
          }}>
            <div style={{ fontSize: 30, fontWeight: 800, color: severityColor[sev], fontFamily: "'Cascadia Code', monospace" }}>{count}</div>
            <div style={{ fontSize: 10, color: "#94a3b8", fontWeight: 600, letterSpacing: 1, marginTop: 2 }}>{sev}</div>
            <div style={{ marginTop: 8, height: 4, background: "#1e293b", borderRadius: 2, overflow: "hidden" }}>
              <div style={{ width: `${(count / maxCount) * 100}%`, height: "100%", background: severityColor[sev], borderRadius: 2, transition: "width .5s ease" }} />
            </div>
          </button>
        ))}
      </div>

      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 10 }}>
        <span style={{ color: "#e2e8f0", fontSize: 14, fontWeight: 600 }}>
          {filter === "ALL" ? `${total} vulnerabilidades` : `${filtered.length} ${filter}`}
        </span>
        {filter !== "ALL" && (
          <button onClick={() => setFilter("ALL")} style={{
            background: "none", border: "1px solid #334155", color: "#94a3b8",
            borderRadius: 6, padding: "4px 12px", cursor: "pointer", fontSize: 12
          }}>Ver todas</button>
        )}
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
        {filtered.map(v => (
          <div key={v.id} onClick={() => setExpanded(expanded === v.id ? null : v.id)} style={{
            background: expanded === v.id ? "#1e293b" : "#0f172a",
            border: `1px solid ${expanded === v.id ? severityColor[v.severity] + "40" : "#1e293b"}`,
            borderRadius: 10, padding: "12px 16px", cursor: "pointer", transition: "all .15s"
          }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8, flexWrap: "wrap" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10, flex: 1, minWidth: 0 }}>
                <SeverityBadge severity={v.severity} />
                <span style={{ color: "#e2e8f0", fontSize: 13, fontWeight: 600, fontFamily: "monospace" }}>{v.id}</span>
                <span style={{ color: "#64748b", fontSize: 12 }}>•</span>
                <span style={{ color: "#94a3b8", fontSize: 12.5 }}>{v.pkg}</span>
              </div>
              <span style={{ color: "#475569", fontSize: 14, flexShrink: 0 }}>{expanded === v.id ? "▲" : "▼"}</span>
            </div>
            {expanded === v.id && (
              <div style={{ marginTop: 12, paddingTop: 12, borderTop: "1px solid #1e293b", animation: "fadeIn .2s ease" }}>
                <div style={{ color: "#cbd5e1", fontSize: 13, marginBottom: 10, lineHeight: 1.5 }}>{v.title}</div>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 8 }}>
                  {[["Tipo", v.type], ["CVSS", v.cvss.toFixed(1)], ["Instalada", v.installed], ["Corregida", v.fixed]].map(([label, val]) => (
                    <div key={label} style={{ background: "#0c1222", borderRadius: 8, padding: "8px 10px" }}>
                      <div style={{ color: "#64748b", fontSize: 10, letterSpacing: 0.5, marginBottom: 2 }}>{label}</div>
                      <div style={{ color: label === "Corregida" ? "#4ade80" : "#e2e8f0", fontSize: 13, fontWeight: 600, fontFamily: "monospace" }}>{val}</div>
                    </div>
                  ))}
                </div>
                <div style={{
                  marginTop: 10, background: "#0f2e1f", border: "1px solid #16a34a30", borderRadius: 8, padding: "8px 12px"
                }}>
                  <span style={{ color: "#4ade80", fontSize: 11, fontWeight: 600 }}>Mitigación: </span>
                  <span style={{ color: "#86efac", fontSize: 11 }}>Actualizar {v.pkg} de {v.installed} a {v.fixed}</span>
                </div>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function GuidePanel() {
  return (
    <div style={{
      background: "#0f172a", border: "1px solid #1e293b", borderRadius: 12,
      padding: "20px 24px", marginBottom: 20
    }}>
      <h3 style={{ fontSize: 16, fontWeight: 700, color: "#e2e8f0", marginBottom: 14, display: "flex", alignItems: "center", gap: 8 }}>
        <span>🪟</span> Guía de instalación real en Windows
      </h3>
      <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        {[
          {
            step: "1",
            title: "Opción A: Con Chocolatey (recomendado)",
            desc: "Abre PowerShell como Administrador y ejecuta:",
            code: "choco install trivy -y",
            note: "Si no tienes Chocolatey: Set-ExecutionPolicy Bypass -Scope Process -Force; iex ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1'))"
          },
          {
            step: "2",
            title: "Opción B: Descarga directa",
            desc: "Descarga el .zip desde GitHub Releases:",
            code: "https://github.com/aquasecurity/trivy/releases",
            note: "Descarga trivy_0.70.0_windows-64bit.zip, extrae y agrega la carpeta al PATH"
          },
          {
            step: "3",
            title: "Opción C: Con Docker Desktop",
            desc: "Si ya tienes Docker Desktop instalado:",
            code: "docker run --rm aquasec/trivy image bkimminich/juice-shop",
            note: "No necesitas instalar Trivy, Docker lo descarga automáticamente"
          }
        ].map(item => (
          <div key={item.step} style={{ background: "#1e293b", borderRadius: 10, padding: "14px 16px" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 6 }}>
              <span style={{
                width: 24, height: 24, borderRadius: "50%", background: "#065A82",
                display: "flex", alignItems: "center", justifyContent: "center",
                fontSize: 12, fontWeight: 700, color: "#fff", flexShrink: 0
              }}>{item.step}</span>
              <span style={{ color: "#e2e8f0", fontSize: 14, fontWeight: 600 }}>{item.title}</span>
            </div>
            <p style={{ color: "#94a3b8", fontSize: 12.5, marginBottom: 6, marginLeft: 34 }}>{item.desc}</p>
            <div style={{
              background: "#012456", borderRadius: 6, padding: "8px 12px", marginLeft: 34,
              fontFamily: "'Cascadia Code', 'Consolas', monospace", fontSize: 12, color: "#56b6c2",
              wordBreak: "break-all"
            }}>{item.code}</div>
            {item.note && (
              <p style={{ color: "#64748b", fontSize: 11, marginTop: 6, marginLeft: 34, fontStyle: "italic" }}>
                💡 {item.note}
              </p>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

export default function App() {
  const [step, setStep] = useState(0);
  const [installMethod, setInstallMethod] = useState("choco");

  const steps = [
    { id: "guide", label: "Guía", icon: "📋" },
    { id: "install", label: "Instalación", icon: "⚙️" },
    { id: "scan", label: "Escaneo", icon: "🔍" },
    { id: "extras", label: "Filtros y SBOM", icon: "📦" },
    { id: "dashboard", label: "Resultados", icon: "📊" },
  ];

  return (
    <div style={{
      minHeight: "100vh", background: "#080e1a",
      fontFamily: "'Segoe UI', 'DM Sans', sans-serif", color: "#e2e8f0"
    }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600;700&display=swap');
        @keyframes blink { 50% { opacity: 0; } }
        @keyframes fadeIn { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        ::-webkit-scrollbar { width: 6px; }
        ::-webkit-scrollbar-track { background: transparent; }
        ::-webkit-scrollbar-thumb { background: #334155; border-radius: 3px; }
      `}</style>

      {/* Header */}
      <div style={{
        borderBottom: "1px solid #1e293b", padding: "14px 24px",
        display: "flex", alignItems: "center", justifyContent: "space-between",
        background: "linear-gradient(180deg, #0c1222 0%, #080e1a 100%)"
      }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <div style={{
            width: 36, height: 36, borderRadius: 10,
            background: "linear-gradient(135deg, #065A82, #00A896)",
            display: "flex", alignItems: "center", justifyContent: "center",
            fontSize: 18, fontWeight: 800, color: "#fff"
          }}>T</div>
          <div>
            <div style={{ fontWeight: 700, fontSize: 15, letterSpacing: -0.3 }}>Trivy SCA — Práctica en Windows</div>
            <div style={{ color: "#64748b", fontSize: 11 }}>Escaneo de OWASP Juice Shop • PowerShell</div>
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <span style={{ fontSize: 14 }}>🪟</span>
          <span style={{
            background: "#0f172a", border: "1px solid #1e293b", borderRadius: 8,
            padding: "5px 12px", fontSize: 11, color: "#64748b", fontFamily: "monospace"
          }}>Windows 11 • PowerShell 7</span>
        </div>
      </div>

      <div style={{ maxWidth: 920, margin: "0 auto", padding: "20px 16px" }}>
        {/* Step nav */}
        <div style={{ display: "flex", gap: 5, marginBottom: 24, overflowX: "auto" }}>
          {steps.map((s, i) => (
            <button key={s.id} onClick={() => setStep(i)} style={{
              flex: 1, display: "flex", alignItems: "center", justifyContent: "center", gap: 6,
              padding: "11px 6px", borderRadius: 10, cursor: "pointer", transition: "all .2s",
              background: step === i ? "linear-gradient(135deg, #065A82, #1C7293)" : "#0f172a",
              border: `1.5px solid ${step === i ? "#00A896" : "#1e293b"}`,
              color: step === i ? "#fff" : "#64748b", fontSize: 12.5, fontWeight: step === i ? 700 : 500,
              boxShadow: step === i ? "0 0 20px #065A8230" : "none", whiteSpace: "nowrap"
            }}>
              <span style={{ fontSize: 14 }}>{s.icon}</span>
              <span>{s.label}</span>
            </button>
          ))}
        </div>

        {/* Content */}
        <div style={{ animation: "fadeIn .3s ease" }} key={step}>

          {/* STEP 0: GUIDE */}
          {step === 0 && (
            <div>
              <GuidePanel />
              <div style={{ display: "flex", justifyContent: "flex-end" }}>
                <button onClick={() => setStep(1)} style={{
                  background: "linear-gradient(135deg, #065A82, #00A896)", border: "none",
                  color: "#fff", padding: "10px 24px", borderRadius: 8, cursor: "pointer",
                  fontSize: 13, fontWeight: 600
                }}>Ver instalación en acción →</button>
              </div>
            </div>
          )}

          {/* STEP 1: INSTALL */}
          {step === 1 && (
            <div>
              <div style={{ marginBottom: 14 }}>
                <h2 style={{ fontSize: 18, fontWeight: 700, marginBottom: 6 }}>Paso 1: Instalación de Trivy en Windows</h2>
                <p style={{ color: "#94a3b8", fontSize: 13 }}>Elige el método de instalación:</p>
              </div>
              <div style={{ display: "flex", gap: 8, marginBottom: 14 }}>
                {[["choco", "Chocolatey"], ["docker", "Docker Desktop"]].map(([key, label]) => (
                  <button key={key} onClick={() => setInstallMethod(key)} style={{
                    background: installMethod === key ? "#065A82" : "#0f172a",
                    border: `1px solid ${installMethod === key ? "#00A896" : "#1e293b"}`,
                    color: installMethod === key ? "#fff" : "#94a3b8",
                    padding: "8px 18px", borderRadius: 8, cursor: "pointer", fontSize: 12.5, fontWeight: 600
                  }}>{label}</button>
                ))}
              </div>
              <WinTermHeader title={installMethod === "choco" ? "choco install trivy" : "docker pull trivy"} />
              <Terminal
                key={installMethod}
                lines={installMethod === "choco" ? INSTALL_LINES : DOCKER_INSTALL_LINES}
                speed={40}
              />
              <div style={{ marginTop: 16, display: "flex", justifyContent: "space-between" }}>
                <button onClick={() => setStep(0)} style={{
                  background: "none", border: "1px solid #334155", color: "#94a3b8",
                  padding: "10px 20px", borderRadius: 8, cursor: "pointer", fontSize: 13
                }}>← Guía</button>
                <button onClick={() => setStep(2)} style={{
                  background: "linear-gradient(135deg, #065A82, #00A896)", border: "none",
                  color: "#fff", padding: "10px 24px", borderRadius: 8, cursor: "pointer", fontSize: 13, fontWeight: 600
                }}>Siguiente: Escaneo →</button>
              </div>
            </div>
          )}

          {/* STEP 2: SCAN */}
          {step === 2 && (
            <div>
              <div style={{ marginBottom: 14 }}>
                <h2 style={{ fontSize: 18, fontWeight: 700, marginBottom: 6 }}>Paso 2: Escaneo de Juice Shop</h2>
                <p style={{ color: "#94a3b8", fontSize: 13 }}>
                  Trivy descarga la imagen Docker, actualiza su base de datos de vulnerabilidades y analiza todas las dependencias.
                </p>
              </div>
              <WinTermHeader title="trivy image bkimminich/juice-shop" />
              <Terminal lines={buildScanLines(VULN_DATA)} speed={22} />
              <div style={{ marginTop: 16, display: "flex", justifyContent: "space-between" }}>
                <button onClick={() => setStep(1)} style={{
                  background: "none", border: "1px solid #334155", color: "#94a3b8",
                  padding: "10px 20px", borderRadius: 8, cursor: "pointer", fontSize: 13
                }}>← Anterior</button>
                <button onClick={() => setStep(3)} style={{
                  background: "linear-gradient(135deg, #065A82, #00A896)", border: "none",
                  color: "#fff", padding: "10px 24px", borderRadius: 8, cursor: "pointer", fontSize: 13, fontWeight: 600
                }}>Siguiente: Filtros y SBOM →</button>
              </div>
            </div>
          )}

          {/* STEP 3: FILTERS + SBOM */}
          {step === 3 && (
            <div>
              <div style={{ marginBottom: 14 }}>
                <h2 style={{ fontSize: 18, fontWeight: 700, marginBottom: 6 }}>Paso 3: Filtrar y exportar</h2>
                <p style={{ color: "#94a3b8", fontSize: 13 }}>
                  Filtramos por severidad, exportamos el reporte en JSON y generamos un SBOM (Software Bill of Materials) en CycloneDX.
                </p>
              </div>
              <WinTermHeader title="trivy — filtros y exportación" />
              <Terminal lines={FILTER_LINES} speed={35} />
              <div style={{ marginTop: 16, display: "flex", justifyContent: "space-between" }}>
                <button onClick={() => setStep(2)} style={{
                  background: "none", border: "1px solid #334155", color: "#94a3b8",
                  padding: "10px 20px", borderRadius: 8, cursor: "pointer", fontSize: 13
                }}>← Anterior</button>
                <button onClick={() => setStep(4)} style={{
                  background: "linear-gradient(135deg, #065A82, #00A896)", border: "none",
                  color: "#fff", padding: "10px 24px", borderRadius: 8, cursor: "pointer", fontSize: 13, fontWeight: 600
                }}>Ver Dashboard →</button>
              </div>
            </div>
          )}

          {/* STEP 4: DASHBOARD */}
          {step === 4 && (
            <div>
              <div style={{ marginBottom: 18 }}>
                <h2 style={{ fontSize: 18, fontWeight: 700, marginBottom: 6 }}>Dashboard de resultados</h2>
                <p style={{ color: "#94a3b8", fontSize: 13 }}>
                  Resumen interactivo. Haz clic en cada severidad para filtrar y en cada CVE para ver detalles y recomendación de mitigación.
                </p>
              </div>
              <DashboardView />
              <div style={{ marginTop: 20, display: "flex", justifyContent: "flex-start" }}>
                <button onClick={() => setStep(3)} style={{
                  background: "none", border: "1px solid #334155", color: "#94a3b8",
                  padding: "10px 20px", borderRadius: 8, cursor: "pointer", fontSize: 13
                }}>← Anterior</button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
