package web

const indexHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NemesIIS Check — CVE-2026-142748 Risk Assessment</title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#0d1117;--surface:#161b22;--border:#30363d;--border-hl:#58a6ff;
  --text:#e6edf3;--text2:#8b949e;--accent:#58a6ff;
  --high:#f85149;--medium:#d29922;--low:#3fb950;--unknown:#8b949e;
  --radius:8px;
}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;
  background:var(--bg);color:var(--text);line-height:1.6;min-height:100vh;
  display:flex;flex-direction:column;align-items:center;padding:2rem 1rem}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
.container{max-width:720px;width:100%}
header{text-align:center;margin-bottom:2rem}
header h1{font-size:1.6rem;font-weight:600;margin-bottom:0.25rem}
header h1 span{color:var(--accent)}
header p{color:var(--text2);font-size:0.9rem}
.card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:1.5rem;margin-bottom:1.5rem}
.disclaimer{border-color:var(--high);background:#1a1215}
.disclaimer h3{color:var(--high);font-size:0.95rem;margin-bottom:0.75rem}
.disclaimer p{color:var(--text2);font-size:0.85rem;margin-bottom:0.75rem}
.disclaimer label{display:flex;align-items:flex-start;gap:0.5rem;cursor:pointer;font-size:0.85rem;color:var(--text)}
.disclaimer input[type="checkbox"]{margin-top:0.2rem;accent-color:var(--accent)}
.form-row{display:flex;gap:0.75rem;margin-top:1rem}
.form-row input{flex:1;padding:0.6rem 0.9rem;background:var(--bg);border:1px solid var(--border);
  border-radius:var(--radius);color:var(--text);font-size:0.95rem;outline:none}
.form-row input:focus{border-color:var(--accent)}
.form-row input::placeholder{color:var(--text2)}
.btn{padding:0.6rem 1.5rem;background:var(--accent);color:#fff;border:none;border-radius:var(--radius);
  font-size:0.95rem;font-weight:600;cursor:pointer;white-space:nowrap}
.btn:hover{opacity:0.9}
.btn:disabled{opacity:0.4;cursor:not-allowed}
.hint{color:var(--text2);font-size:0.8rem;margin-top:0.5rem}
#status{color:var(--text2);font-size:0.9rem;margin-top:1rem;display:none}
#result{display:none}
.result-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:1rem}
.result-header h3{font-size:1.1rem}
.risk-badge{display:inline-block;padding:0.25rem 0.9rem;border-radius:999px;font-size:0.85rem;
  font-weight:700;text-transform:uppercase;letter-spacing:0.03em}
.risk-HIGH{background:rgba(248,81,73,0.15);color:var(--high);border:1px solid var(--high)}
.risk-MEDIUM{background:rgba(210,153,34,0.15);color:var(--medium);border:1px solid var(--medium)}
.risk-LOW{background:rgba(63,185,80,0.15);color:var(--low);border:1px solid var(--low)}
.risk-UNKNOWN,.risk-NA{background:rgba(139,148,158,0.15);color:var(--unknown);border:1px solid var(--unknown)}
.info-grid{display:grid;grid-template-columns:auto 1fr;gap:0.4rem 1rem;font-size:0.9rem;margin-bottom:1.25rem}
.info-grid dt{color:var(--text2);white-space:nowrap}
.info-grid dd{color:var(--text);word-break:break-all}
.factors{margin-top:1rem}
.factors h4{font-size:0.9rem;color:var(--text2);margin-bottom:0.5rem}
.factors ul{list-style:none;padding:0}
.factors li{padding:0.4rem 0.6rem;font-size:0.85rem;border-left:3px solid var(--border);margin-bottom:0.4rem;
  background:rgba(255,255,255,0.02);border-radius:0 var(--radius) var(--radius) 0}
.factors li.factor-high{border-left-color:var(--high)}
.factors li.factor-info{border-left-color:var(--accent)}
.details{margin-top:1rem;padding-top:1rem;border-top:1px solid var(--border)}
.details h4{font-size:0.9rem;color:var(--text2);margin-bottom:0.5rem}
.recommendation{margin-top:1.25rem;padding:1rem;border-radius:var(--radius);font-size:0.85rem;line-height:1.5}
.rec-HIGH{background:rgba(248,81,73,0.08);border:1px solid rgba(248,81,73,0.3)}
.rec-MEDIUM{background:rgba(210,153,34,0.08);border:1px solid rgba(210,153,34,0.3)}
.rec-LOW{background:rgba(63,185,80,0.08);border:1px solid rgba(63,185,80,0.3)}
.rec-UNKNOWN,.rec-NA{background:rgba(139,148,158,0.08);border:1px solid rgba(139,148,158,0.3)}
footer{margin-top:2rem;text-align:center;color:var(--text2);font-size:0.8rem}
footer a{color:var(--text2)}
.not-iis{color:var(--text2);font-size:0.95rem;text-align:center;padding:2rem 0}
@media(max-width:600px){
  .form-row{flex-direction:column}
  .info-grid{grid-template-columns:1fr;gap:0.2rem}
  .info-grid dt{font-weight:600}
}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>Nemes<span>IIS</span> Check</h1>
    <p>CVE-2026-142748 — Remote risk assessment for IIS / ASP.NET endpoints</p>
  </header>

  <div class="card disclaimer">
    <h3>Identification Only</h3>
    <p>This tool is strictly for <strong>identifying</strong> systems that may be affected by
       CVE-2026-142748 (NemesIIS) so they can be <strong>patched as instructed by Microsoft</strong>.
       It sends only ordinary GET requests that any browser would make. It does not send exploit
       traffic, payloads, or traversal sequences.</p>
    <p>You must only use this tool against systems you own or have explicit written authorisation
       to test. After identification, apply the December 2026 .NET Framework security update from
       Microsoft and restart the server.</p>
    <label>
      <input type="checkbox" id="consent">
      I confirm that I own this host or have written authorisation to test it, and I will use the results only to apply the Microsoft security update.
    </label>
  </div>

  <div class="card">
    <div class="form-row">
      <input type="text" id="target" placeholder="e.g. 10.0.0.1, example.com:8080, https://web.example.com" disabled>
      <button class="btn" id="checkBtn" disabled onclick="runCheck()">Check</button>
    </div>
    <div class="hint">Enter a hostname, IP, host:port, or full URL.</div>
    <div id="status"></div>
  </div>

  <div id="result"></div>

  <footer>
    <p><a href="https://github.com/pretera/nemesiis-toolkit">nemesiis-toolkit</a> by <a href="https://pretera.com">Pretera</a> &middot; For identification and patching only</p>
    <p style="margin-top:0.3rem">This is a risk assessment, not a definitive vulnerability scan. Apply the <a href="https://msrc.microsoft.com">Microsoft security update</a> and run Test-NemesIIS.ps1 on the host for a definitive patch verdict.</p>
  </footer>
</div>

<script>
const consent = document.getElementById('consent');
const target = document.getElementById('target');
const checkBtn = document.getElementById('checkBtn');
const status = document.getElementById('status');
const resultDiv = document.getElementById('result');

consent.addEventListener('change', () => {
  target.disabled = !consent.checked;
  checkBtn.disabled = !consent.checked;
  if (consent.checked) target.focus();
});

target.addEventListener('keydown', e => {
  if (e.key === 'Enter' && !checkBtn.disabled) runCheck();
});

async function runCheck() {
  const t = target.value.trim();
  if (!t) return;
  checkBtn.disabled = true;
  status.style.display = 'block';
  status.textContent = 'Probing ' + t + ' ...';
  resultDiv.style.display = 'none';

  try {
    const resp = await fetch('/api/check', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({target: t})
    });
    const data = await resp.json();
    status.style.display = 'none';
    checkBtn.disabled = false;

    if (data.error && !data.classification) {
      resultDiv.innerHTML = '<div class="card not-iis">' + esc(data.error) + '</div>';
      resultDiv.style.display = 'block';
      return;
    }
    renderResult(data);
  } catch (err) {
    status.textContent = 'Request failed: ' + err.message;
    checkBtn.disabled = false;
  }
}

function renderResult(d) {
  if (d.classification === 'not IIS' || d.classification === 'unreachable') {
    let msg = d.classification === 'unreachable'
      ? 'Host is unreachable or did not respond.'
      : 'This host does not appear to be running Microsoft IIS.';
    if (d.server_header) msg += ' Server: ' + esc(d.server_header);
    resultDiv.innerHTML = '<div class="card not-iis">' + msg + '</div>';
    resultDiv.style.display = 'block';
    return;
  }

  const c = d.check || {};
  const risk = c.risk_level || 'N/A';
  const riskClass = risk === 'N/A' ? 'NA' : risk;
  const factors = c.risk_factors || [];
  const indicators = d.aspnet_indicators || [];

  let html = '<div class="card">';
  html += '<div class="result-header">';
  html += '<h3>' + esc(d.host) + ':' + esc(d.port) + ' (' + esc(d.protocol) + ')</h3>';
  html += '<span class="risk-badge risk-' + riskClass + '">' + esc(risk) + '</span>';
  html += '</div>';

  html += '<dl class="info-grid">';
  html += '<dt>Classification</dt><dd>' + esc(d.classification) + '</dd>';
  html += '<dt>Server</dt><dd>' + esc(d.server_header || '—') + '</dd>';
  if (d.iis_version) html += '<dt>IIS Version</dt><dd>' + esc(d.iis_version) + '</dd>';
  if (indicators.length) html += '<dt>ASP.NET</dt><dd>' + esc(indicators.join('; ')) + '</dd>';
  html += '<dt>HTTP Status</dt><dd>' + (d.status_code || '—') + '</dd>';
  if (d.tls_invalid) html += '<dt>TLS</dt><dd>Invalid certificate</dd>';
  html += '</dl>';

  if (factors.length) {
    html += '<div class="factors"><h4>Risk Factors</h4><ul>';
    for (const f of factors) {
      const cls = f.includes('published chain') || f.includes('end of extended') || f.includes('.NET 2.0')
        ? 'factor-high' : 'factor-info';
      html += '<li class="' + cls + '">' + esc(f) + '</li>';
    }
    html += '</ul></div>';
  }

  if (c.cookieless_detail || c.error_page_version) {
    html += '<div class="details"><h4>Check Details</h4>';
    html += '<dl class="info-grid">';
    if (c.cookieless_detail) html += '<dt>Cookieless Sessions</dt><dd>' + esc(c.cookieless_detail) + '</dd>';
    html += '<dt>Error Page Version</dt><dd>' + esc(c.error_page_version || 'not disclosed') + '</dd>';
    html += '</dl></div>';
  }

  html += '<div class="recommendation rec-' + riskClass + '">';
  if (risk === 'HIGH') {
    html += '<strong>HIGH risk for CVE-2026-142748.</strong> The published attack chain is likely reachable on this host. Prioritise patching and run <code>Test-NemesIIS.ps1</code> on the server for a definitive verdict.';
  } else if (risk === 'MEDIUM') {
    html += '<strong>MEDIUM risk.</strong> ASP.NET on .NET Framework is confirmed but no high-risk signals were observed remotely. The host may still be vulnerable — run <code>Test-NemesIIS.ps1</code> for a definitive verdict.';
  } else if (risk === 'LOW') {
    html += '<strong>LOW risk.</strong> IIS is present but ASP.NET was not detected. If ASP.NET is configured behind a reverse proxy, it may not be visible. Verify with <code>Test-NemesIIS.ps1</code>.';
  } else if (risk === 'UNKNOWN') {
    html += 'Risk could not be determined — the host was unreachable during active checks.';
  } else {
    html += 'This host does not appear to be running IIS with ASP.NET.';
  }
  html += '</div>';
  html += '</div>';

  resultDiv.innerHTML = html;
  resultDiv.style.display = 'block';
}

function esc(s) {
  if (!s) return '';
  const d = document.createElement('div');
  d.textContent = s;
  return d.innerHTML;
}
</script>
</body>
</html>`
