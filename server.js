const http = require('http');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

const store = require('./lib/store');
const probes = require('./lib/probes');

const PORT = Number(process.env.PORT || 3456);
const HOST = process.env.HOST || (process.env.PORT ? '0.0.0.0' : '127.0.0.1');
const PUBLIC_DIR = path.join(__dirname, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png'
};

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const map = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > -1) {
      map[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return map;
}

function getAuthUser(req) {
  const cookies = parseCookies(req);
  const authHeader = req.headers.authorization || '';
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
  const token = bearer || cookies.tp_session || null;
  return { user: store.getSessionUser(token), token };
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 2 * 1024 * 1024) {
        reject(new Error('Payload too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!raw.trim()) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(JSON.stringify(data));
}

function escapeHtml(str) {
  return String(str || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function ensureLocalHostEnrolled(actor) {
  const scoped = store.listScopedState(actor);
  let local = scoped.devices.find((d) => d.isLocalHost);
  if (!local) {
    const tel = probes.getLiveTelemetry();
    local = store.upsertDevice(
      {
        name: tel.hostname || 'Local Workstation',
        deviceType: 'Computer',
        os: `Windows (${tel.release} ${tel.arch})`,
        location: actor.accountGroup === 'personal' ? 'My Computer' : 'Local Diagnostic Host',
        ipAddress: tel.interfaces[0] ? tel.interfaces[0].address : '127.0.0.1',
        isLocalHost: true,
        status: 'Ready'
      },
      actor
    );
  }
  return local;
}

function resolveDeviceContext(actor, deviceId) {
  const scoped = store.listScopedState(actor);
  if (!deviceId || deviceId === 'local-host') {
    const local = scoped.devices.find((d) => d.isLocalHost);
    if (local) return local;
    const tel = probes.getLiveTelemetry();
    return { id: 'local-host', name: tel.hostname || 'Local Workstation', deviceType: 'Computer', isLocalHost: true };
  }
  return scoped.devices.find((d) => d.id === deviceId) || { id: deviceId, name: 'Bench Device', deviceType: 'Computer' };
}

function formatReportExport(record, format) {
  if (format === 'json') {
    return { contentType: 'application/json; charset=utf-8', filename: `${record.id}.json`, body: JSON.stringify(record, null, 2) };
  }
  if (format === 'html') {
    const findingsHtml = (record.findings || []).map((f) => `<tr><td><strong>${escapeHtml(f.component)}</strong></td><td>${escapeHtml(String(f.severity || '').toUpperCase())}</td><td>${escapeHtml(f.status || '')}</td><td>${escapeHtml(f.detail || '')}</td></tr>`).join('');
    const recsHtml = (record.recommendations || []).map((r) => `<li>${escapeHtml(r)}</li>`).join('');
    return {
      contentType: 'text/html; charset=utf-8',
      filename: `${record.id}.html`,
      body: `<!doctype html><html><head><meta charset="utf-8"><title>TechPulse Report ${escapeHtml(record.id)}</title>
<style>body{font-family:system-ui,sans-serif;color:#0f172a;max-width:900px;margin:32px auto;padding:0 20px}.meta{color:#475569;font-size:14px;margin-bottom:18px}.score{display:inline-block;padding:6px 14px;border-radius:999px;background:#e2e8f0;font-weight:700}table{width:100%;border-collapse:collapse;margin:18px 0}th,td{border:1px solid #cbd5e1;padding:10px;text-align:left;font-size:13px;vertical-align:top}th{background:#f1f5f9}</style></head><body>
<h1>TechPulse Diagnostic Report: ${escapeHtml(record.title)}</h1>
<div class="meta">Report ID: ${escapeHtml(record.id)} · Category: ${escapeHtml(record.category)} · Device: ${escapeHtml(record.deviceName)} (${escapeHtml(record.deviceType)})<br>
Operator: ${escapeHtml(record.technicianName)} (${escapeHtml(record.technicianBadge || '')}) ${record.technicianVerifiedIT ? '· ✓ Verified IT Personnel' : ''} · ${escapeHtml(record.createdAt)}</div>
<div class="score">Health Score: ${record.healthScore}/100 · Status: ${escapeHtml(record.status)}</div>
<p><strong>Summary:</strong> ${escapeHtml(record.summary)}</p>
<h2>Findings</h2><table><thead><tr><th>Component</th><th>Severity</th><th>State</th><th>Details</th></tr></thead><tbody>${findingsHtml}</tbody></table>
<h2>Recommendations</h2><ul>${recsHtml}</ul></body></html>`
    };
  }
  const lines = [
    `# TechPulse Diagnostic Report: ${record.title}`,
    `- **Report ID:** ${record.id}`,
    `- **Category:** ${record.category}`,
    `- **Device:** ${record.deviceName} (${record.deviceType})`,
    `- **Health Score:** ${record.healthScore}/100 (${record.status})`,
    `- **Operator:** ${record.technicianName} (${record.technicianBadge || 'N/A'})${record.technicianVerifiedIT ? ' · Verified IT Personnel' : ''}`,
    `- **Timestamp:** ${record.createdAt}`,
    '',
    `## Summary`,
    record.summary,
    '',
    `## Findings`,
    ...(record.findings || []).map((f) => `- **[${String(f.severity || '').toUpperCase()}] ${f.component}** (${f.status}): ${f.detail}`),
    '',
    `## Recommendations`,
    ...(record.recommendations || []).map((r) => `- ${r}`)
  ];
  return { contentType: 'text/markdown; charset=utf-8', filename: `${record.id}.md`, body: lines.join('\n') };
}

const sseClients = new Set();

function broadcastNotificationRefresh() {
  const db = store.readDb();
  const unread = db.notifications.filter((n) => !n.read).length;
  const payload = JSON.stringify({ type: 'notifications', unread });
  for (const client of sseClients) {
    try { client.write(`event: notifications\ndata: ${payload}\n\n`); } catch { sseClients.delete(client); }
  }
}

setInterval(() => {
  if (sseClients.size === 0) return;
  const telemetry = probes.getLiveTelemetry();
  const payload = JSON.stringify(telemetry);
  for (const client of sseClients) {
    try { client.write(`event: telemetry\ndata: ${payload}\n\n`); } catch { sseClients.delete(client); }
  }
}, 2500);

const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = urlObj.pathname;

  try {
    // Public Auth & Verification Lookup Routes
    if (pathname === '/api/auth/status' && req.method === 'GET') {
      const status = store.getAuthStatus();
      const { user } = getAuthUser(req);
      return sendJson(res, 200, { ...status, user });
    }

    if (pathname === '/api/verify/personnel' && req.method === 'GET') {
      const q = urlObj.searchParams.get('q') || '';
      const org = urlObj.searchParams.get('org') || '';
      return sendJson(res, 200, store.lookupVerification(q, org));
    }

    if (pathname === '/api/auth/register' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const { user: currentUser } = getAuthUser(req);
      const created = store.registerAccount(body, currentUser);

      if (!currentUser) {
        const login = store.loginAccount({ identifier: created.email, password: body.password });
        ensureLocalHostEnrolled(login.user);
        broadcastNotificationRefresh();
        return sendJson(
          res,
          201,
          { user: login.user, token: login.token },
          { 'Set-Cookie': `tp_session=${encodeURIComponent(login.token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=86400` }
        );
      }

      broadcastNotificationRefresh();
      return sendJson(res, 201, { user: created });
    }

    if (pathname === '/api/auth/login' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const login = store.loginAccount(body);
      ensureLocalHostEnrolled(login.user);
      return sendJson(
        res,
        200,
        { user: login.user, token: login.token },
        { 'Set-Cookie': `tp_session=${encodeURIComponent(login.token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=86400` }
      );
    }

    if (pathname === '/api/auth/logout' && req.method === 'POST') {
      const { token } = getAuthUser(req);
      store.logoutSession(token);
      return sendJson(res, 200, { ok: true }, { 'Set-Cookie': 'tp_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0' });
    }

    // Companion Bridge Routes accessible by a second working device using the Link Code
    if (pathname.startsWith('/api/companion/sessions/') && req.method === 'GET') {
      const code = pathname.split('/')[4];
      const session = store.getCompanionByCode(code);
      if (!session) return sendJson(res, 404, { error: 'Companion session code not found.' });
      return sendJson(res, 200, { session });
    }

    if (pathname.startsWith('/api/companion/sessions/') && pathname.endsWith('/submit') && req.method === 'POST') {
      const code = pathname.split('/')[4];
      const body = await readJsonBody(req);
      const { session, entry } = store.submitCompanionEntry(code, body);
      const analysis = probes.analyzeDeadDeviceEvidence({
        targetModel: session.targetModel,
        deviceCategory: session.deviceCategory || 'Phone',
        platform: session.platform,
        usbDetectedMode: entry.usbDetectedMode,
        usbVoltageV: entry.usbVoltageV,
        usbCurrentA: entry.usbCurrentA,
        ledOrBeepCode: entry.ledOrBeepCode,
        externalMonitorState: entry.externalMonitorState,
        crashOrPanicText: entry.crashOrPanicText,
        cloudFindMyState: entry.cloudFindMyState,
        notes: entry.notes || session.symptomSummary
      });

      const saved = store.saveDiagnosticRecord({
        category: 'Dead Device Bridge',
        title: `Dead/Off Device Check: ${session.targetModel} (${session.code})`,
        deviceId: 'companion-' + session.code,
        deviceName: session.targetModel,
        deviceType: session.deviceCategory || 'Phone',
        ...analysis,
        metrics: { sessionCode: session.code, entry },
        technician: {
          id: session.createdById,
          fullName: `${session.createdBy} (via ${entry.submittedFrom})`,
          badgeId: session.code,
          orgId: session.orgId,
          itVerified: false
        }
      });

      broadcastNotificationRefresh();
      return sendJson(res, 200, { session, entry, analysis, record: saved.record });
    }

    // Protected API Guard
    if (pathname.startsWith('/api/')) {
      const { user } = getAuthUser(req);
      if (!user) return sendJson(res, 401, { error: 'Authentication required. Sign in with a registered account.' });

      if (pathname === '/api/stream' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
        res.write(`event: telemetry\ndata: ${JSON.stringify(probes.getLiveTelemetry())}\n\n`);
        sseClients.add(res);
        req.on('close', () => sseClients.delete(res));
        return;
      }

      if (pathname === '/api/telemetry/live' && req.method === 'GET') {
        return sendJson(res, 200, probes.getLiveTelemetry());
      }

      if (pathname === '/api/state' && req.method === 'GET') {
        const scoped = store.listScopedState(user);
        return sendJson(res, 200, {
          user,
          telemetry: probes.getLiveTelemetry(),
          ...scoped
        });
      }

      if (pathname === '/api/diagnose/full' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const device = resolveDeviceContext(user, body.deviceId);
        const targetHost = body.targetHost || '1.1.1.1';

        const [hw, sec, sw, net, lag] = await Promise.all([
          probes.runHardwareProbe(),
          probes.runVirusProbe(),
          probes.runSoftwareProbe(),
          probes.runNetworkProbe({ targetHost, ports: [80, 443, 53] }),
          probes.runLagCauseProbe({ targetHost })
        ]);

        const avgScore = Math.round((hw.healthScore + sec.healthScore + sw.healthScore + net.healthScore + lag.healthScore) / 5);
        const minScore = Math.min(hw.healthScore, sec.healthScore, sw.healthScore, net.healthScore, lag.healthScore);
        const combinedScore = Math.round(avgScore * 0.65 + minScore * 0.35);
        const status = combinedScore >= 85 ? 'Healthy' : combinedScore >= 60 ? 'Warning' : 'Critical';

        const findings = [
          ...hw.findings.map((f) => ({ ...f, component: `[HW] ${f.component}` })),
          ...sec.findings.map((f) => ({ ...f, component: `[SEC] ${f.component}` })),
          ...sw.findings.map((f) => ({ ...f, component: `[SW] ${f.component}` })),
          ...net.findings.map((f) => ({ ...f, component: `[NET] ${f.component}` })),
          { component: '[LAG] Lag Cause Verdict', severity: lag.healthScore < 65 ? 'warning' : 'ok', status: lag.status, detail: lag.verdict }
        ];
        const recommendations = [...new Set([...hw.recommendations, ...sec.recommendations, ...sw.recommendations, ...net.recommendations, ...lag.recommendations])];
        const alertsToRaise = [...hw.alertsToRaise, ...sec.alertsToRaise, ...sw.alertsToRaise, ...net.alertsToRaise, ...lag.alertsToRaise];

        const saved = store.saveDiagnosticRecord({
          category: 'Full Scan',
          title: `Full System Diagnostic — ${device.name}`,
          deviceId: device.id,
          deviceName: device.name,
          deviceType: device.deviceType,
          healthScore: combinedScore,
          status,
          summary: `Hardware ${hw.healthScore} · Security ${sec.healthScore} · Software ${sw.healthScore} · Network ${net.healthScore} · Lag ${lag.healthScore}`,
          findings,
          recommendations,
          metrics: { hardware: hw.metrics, security: sec.metrics, software: sw.metrics, network: net.metrics, lag: lag.metrics },
          technician: user,
          alertsToRaise
        });

        broadcastNotificationRefresh();
        return sendJson(res, 200, saved);
      }

      if (pathname === '/api/diagnose/hardware' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const device = resolveDeviceContext(user, body.deviceId);
        const result = await probes.runHardwareProbe();
        const saved = store.saveDiagnosticRecord({
          category: 'Hardware',
          title: `Hardware, GPU, Cooling & NIC Probe — ${device.name}`,
          deviceId: device.id,
          deviceName: device.name,
          deviceType: device.deviceType,
          ...result,
          technician: user
        });
        broadcastNotificationRefresh();
        return sendJson(res, 200, saved);
      }

      if (pathname === '/api/diagnose/lag-cause' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const device = resolveDeviceContext(user, body.deviceId);
        const result = await probes.runLagCauseProbe({ targetHost: body.targetHost || '1.1.1.1' });
        const saved = store.saveDiagnosticRecord({
          category: 'Lag & Network',
          title: `System Lag vs Network Bottleneck Check — ${device.name}`,
          deviceId: device.id,
          deviceName: device.name,
          deviceType: device.deviceType,
          ...result,
          technician: user
        });
        broadcastNotificationRefresh();
        return sendJson(res, 200, { ...saved, verdict: result.verdict });
      }

      if (pathname === '/api/diagnose/symptoms' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const analysis = probes.analyzeDeviceSymptoms(body);
        const findings = analysis.diagnoses.map((d) => ({
          component: d.fault,
          severity: d.severity,
          status: d.likelihood,
          detail: d.checks.join(' | ')
        }));
        const saved = store.saveDiagnosticRecord({
          category: analysis.deviceCategory === 'Phone' ? 'Mobile/Phone' : 'Hardware',
          title: `${analysis.deviceCategory} Fault Triage — ${body.deviceName || 'Bench Unit'}`,
          deviceId: 'bench-target',
          deviceName: body.deviceName || `${analysis.deviceCategory} Bench Unit`,
          deviceType: analysis.deviceCategory,
          healthScore: analysis.healthScore,
          status: analysis.healthScore >= 80 ? 'Healthy' : analysis.healthScore >= 60 ? 'Warning' : 'Critical',
          summary: `Analyzed symptoms${body.errorCode ? ` and code "${body.errorCode}"` : ''}.`,
          findings,
          recommendations: analysis.diagnoses.flatMap((d) => d.checks),
          metrics: analysis,
          technician: user
        });
        broadcastNotificationRefresh();
        return sendJson(res, 200, { ...saved, analysis });
      }

      if (pathname === '/api/companion/usb-probe' && req.method === 'POST') {
        const usbResult = await probes.probeUsbConnectedDevices();
        return sendJson(res, 200, usbResult);
      }

      if (pathname === '/api/companion/sessions' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const session = store.createCompanionSession(body, user);
        return sendJson(res, 201, { session });
      }

      if (pathname === '/api/diagnose/virus' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const device = resolveDeviceContext(user, body.deviceId);
        const result = await probes.runVirusProbe();
        const saved = store.saveDiagnosticRecord({
          category: 'Virus & Security',
          title: `Malware & Security Shield Scan — ${device.name}`,
          deviceId: device.id,
          deviceName: device.name,
          deviceType: device.deviceType,
          ...result,
          technician: user
        });
        broadcastNotificationRefresh();
        return sendJson(res, 200, saved);
      }

      if (pathname === '/api/diagnose/inspect-file' && req.method === 'POST') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, probes.inspectFileOrMalwareIndicators(body));
      }

      if (pathname === '/api/diagnose/software' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const device = resolveDeviceContext(user, body.deviceId);
        const result = await probes.runSoftwareProbe();
        const saved = store.saveDiagnosticRecord({
          category: 'Software Blocker',
          title: `Software Runtime & Package Audit — ${device.name}`,
          deviceId: device.id,
          deviceName: device.name,
          deviceType: device.deviceType,
          ...result,
          technician: user
        });
        broadcastNotificationRefresh();
        return sendJson(res, 200, saved);
      }

      if (pathname === '/api/diagnose/app-blocker' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const analysis = await probes.analyzeAppBlocker(body);
        const findings = analysis.blockers.map((b) => ({
          component: b.reason,
          severity: b.severity,
          status: b.severity === 'critical' ? 'Blocked' : b.severity === 'warning' ? 'Caution' : 'Info',
          detail: b.evidence
        }));
        const saved = store.saveDiagnosticRecord({
          category: 'Software Blocker',
          title: `App Install/Launch Check: ${analysis.appName} (${analysis.platform})`,
          deviceId: 'local-host',
          deviceName: analysis.appName,
          deviceType: analysis.platform,
          healthScore: analysis.healthScore,
          status: analysis.canInstallOrRun ? (analysis.healthScore < 85 ? 'Warning' : 'Healthy') : 'Critical',
          summary: `${analysis.blockers.length} blocker factor(s) checked for ${analysis.appName}.`,
          findings,
          recommendations: analysis.fixes,
          metrics: analysis,
          technician: user
        });
        broadcastNotificationRefresh();
        return sendJson(res, 200, { ...saved, analysis });
      }

      if (pathname === '/api/diagnose/network' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const device = resolveDeviceContext(user, body.deviceId);
        const result = await probes.runNetworkProbe({
          targetHost: body.targetHost || '1.1.1.1',
          ports: body.ports || [80, 443, 53],
          includeTrace: Boolean(body.includeTrace)
        });
        const saved = store.saveDiagnosticRecord({
          category: 'Network',
          title: `Advanced Network Probe (${result.metrics.targetHost})`,
          deviceId: device.id,
          deviceName: device.name,
          deviceType: device.deviceType,
          ...result,
          technician: user
        });
        broadcastNotificationRefresh();
        return sendJson(res, 200, saved);
      }

      if (pathname === '/api/devices' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const device = store.upsertDevice(body, user);
        broadcastNotificationRefresh();
        return sendJson(res, 201, { device });
      }

      if (pathname === '/api/organizations' && req.method === 'POST') {
        if (!user.itVerified) {
          return sendJson(res, 403, { error: 'Only verified IT personnel can add sub-sites or organizations.' });
        }
        const body = await readJsonBody(req);
        const org = store.createOrganization(body, user);
        broadcastNotificationRefresh();
        return sendJson(res, 201, { organization: org });
      }

      if (pathname === '/api/tickets' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const ticket = store.createTicket(body, user);
        broadcastNotificationRefresh();
        return sendJson(res, 201, { ticket });
      }

      if (pathname.startsWith('/api/tickets/') && req.method === 'PATCH') {
        if (!user.itVerified) return sendJson(res, 403, { error: 'Only verified IT personnel can update ticket status.' });
        const id = pathname.split('/')[3];
        const body = await readJsonBody(req);
        return sendJson(res, 200, { ticket: store.updateTicketStatus(id, body.status, body.resolutionNotes, user) });
      }

      if (pathname.startsWith('/api/alerts/') && req.method === 'PATCH') {
        const id = pathname.split('/')[3];
        const body = await readJsonBody(req);
        return sendJson(res, 200, { alert: store.updateAlertStatus(id, body.status, user) });
      }

      if (pathname === '/api/notifications/read' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const notifications = store.markNotificationsRead(body.ids || 'all', user);
        broadcastNotificationRefresh();
        return sendJson(res, 200, { notifications });
      }

      if (pathname.startsWith('/api/personnel/') && pathname.endsWith('/verify') && req.method === 'PATCH') {
        const id = pathname.split('/')[3];
        const body = await readJsonBody(req);
        const updated = store.verifyPersonnelAccess(id, body, user);
        broadcastNotificationRefresh();
        return sendJson(res, 200, { personnel: updated });
      }

      if (pathname.startsWith('/api/personnel/') && req.method === 'PATCH') {
        if (!user.itVerified || !['Org Admin', 'IT Manager', 'Lead IT Admin'].includes(user.orgRole || user.role)) {
          return sendJson(res, 403, { error: 'Only verified Org Admins can modify personnel access.' });
        }
        const id = pathname.split('/')[3];
        const body = await readJsonBody(req);
        return sendJson(res, 200, { personnel: store.updatePersonnelStatus(id, body, user) });
      }

      if (pathname.startsWith('/api/reports/') && pathname.endsWith('/export') && req.method === 'GET') {
        const id = pathname.split('/')[3];
        const format = urlObj.searchParams.get('format') || 'md';
        const scoped = store.listScopedState(user);
        const record = scoped.diagnostics.find((d) => d.id === id);
        if (!record) return sendJson(res, 404, { error: 'Diagnostic report not found.' });
        const exported = formatReportExport(record, format);
        res.writeHead(200, { 'Content-Type': exported.contentType, 'Content-Disposition': `attachment; filename="${exported.filename}"` });
        return res.end(exported.body);
      }

      return sendJson(res, 404, { error: 'API route not found' });
    }

    // Static Asset Serving
    const cleanPath = pathname === '/' ? '/index.html' : pathname;
    const safePath = path.normalize(cleanPath).replace(/^(\.\.[/\\])+/, '');
    const filePath = path.join(PUBLIC_DIR, safePath);
    if (!filePath.startsWith(PUBLIC_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      const indexFile = path.join(PUBLIC_DIR, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return fs.createReadStream(indexFile).pipe(res);
      }
      res.writeHead(404);
      return res.end('Not found');
    }

    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
    fs.createReadStream(filePath).pipe(res);
  } catch (err) {
    console.error('Server error:', err);
    sendJson(res, 400, { error: err.message || 'Request failed' });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`TechPulse Diagnostics server listening on http://${HOST}:${PORT}`);
});
