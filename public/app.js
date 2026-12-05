(() => {
  const state = {
    user: null,
    personnel: [],
    organizations: [],
    devices: [],
    diagnostics: [],
    alerts: [],
    tickets: [],
    notifications: [],
    companionSessions: [],
    telemetry: null,
    cpuHistory: [],
    ramHistory: [],
    sse: null,
    activeView: 'dashboard',
    loginGroup: 'any',
    regGroup: 'personal',
    regProfile: 'user',
    regOrgMode: 'create'
  };

  const VIEW_META = {
    dashboard: ['System Health Dashboard', 'Real-time health, alerts & 1-click smart diagnostics'],
    hardware: ['Hardware, GPU & Cooling', 'Storage SMART, GPU TDR, thermal zones, network adapters & fault triage'],
    companion: ['Dead / Switched-Off Device Bridge', 'Diagnose a powered-off laptop, desktop, or phone via USB/drive dock or another device'],
    virus: ['Virus & Security Shield', 'Active threat detection, persistence keys & file integrity check'],
    software: ['Software & App Blocker Lab', 'Diagnose why apps fail to install or run & audit local runtimes'],
    network: ['Network & Lag Diagnostics', 'Detect whether the network is causing system lag, plus DNS/Ping/Ports/TLS'],
    fleet: ['Company & School IT Workspace', 'Manage organization devices and IT support tickets'],
    reports: ['Reports & Troubleshooting History', 'Signed diagnostic audit trail & HTML/Markdown/JSON exports'],
    personnel: ['IT Verification & Personnel', 'Verify whether someone is real Company IT Personnel and manage staff']
  };

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }

  function showToast(title, message = '', type = 'info') {
    const wrap = $('toast-container');
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.innerHTML = `<strong>${esc(title)}</strong>${message ? `<div class="muted">${esc(message)}</div>` : ''}`;
    wrap.appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  function fmtTime(iso) {
    if (!iso) return '—';
    try { return new Date(iso).toLocaleString(); } catch { return iso; }
  }

  function fmtUptime(sec) {
    if (!sec && sec !== 0) return '--';
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    return d > 0 ? `${d}d ${h}h` : `${h}h ${m}m`;
  }

  function sevPill(sev) {
    const s = String(sev || 'info').toLowerCase();
    const cls = s === 'ok' || s === 'healthy' || s === 'success' ? 'pill-ok'
      : s === 'warning' || s === 'caution' ? 'pill-warning'
      : s === 'critical' || s === 'blocked' ? 'pill-critical'
      : 'pill-info';
    return `<span class="pill ${cls}">${esc(sev)}</span>`;
  }

  // Determine effective UI role ('user' | 'worker' | 'it_personnel')
  // Unverified IT applicants are safely restricted to 'worker' until verified by an Org Admin!
  function effectiveProfile(user) {
    if (!user) return 'user';
    if (user.accountGroup === 'personal') return 'user';
    if (user.profileType === 'it_personnel' && user.itVerified) return 'it_personnel';
    return 'worker';
  }

  function initTheme() {
    const saved = localStorage.getItem('tp_theme') || 'light';
    document.documentElement.setAttribute('data-theme', saved);
    $('theme-toggle').addEventListener('click', () => {
      const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      localStorage.setItem('tp_theme', next);
    });
  }

  // ---- Auth & 2-Group / 3-Profile Setup ----
  function setRegisterStep(step) {
    $('reg-step-1').classList.toggle('hidden', step !== 1);
    $('reg-step-2').classList.toggle('hidden', step !== 2);
    $('register-error').classList.add('hidden');
  }

  function syncRegisterFormUI() {
    const isOrg = state.regGroup === 'organization';
    const isIT = state.regProfile === 'it_personnel';
    $('reg-org-box').classList.toggle('hidden', !isOrg);
    $('reg-it-mode-row').classList.toggle('hidden', !(isOrg && isIT));
    $('reg-chosen-badge').textContent = !isOrg ? 'Personal User' : isIT ? 'IT Personnel (Organization)' : 'Company Worker';

    if (!isOrg) {
      $('reg-org-create').classList.add('hidden');
      $('reg-org-join').classList.add('hidden');
      $('reg-submit-btn').textContent = 'Register Personal Account';
      return;
    }

    if (!isIT) {
      $('reg-org-create').classList.add('hidden');
      $('reg-org-join').classList.remove('hidden');
      $('reg-itkey-wrap').classList.add('hidden');
      $('reg-org-join-hint').textContent = 'Enter your company Organization Code to join as a Company Worker.';
      $('reg-submit-btn').textContent = 'Join Organization as Worker';
    } else {
      const creating = state.regOrgMode === 'create';
      $('reg-org-create').classList.toggle('hidden', !creating);
      $('reg-org-join').classList.toggle('hidden', creating);
      $('reg-itkey-wrap').classList.remove('hidden');
      $('reg-org-join-hint').textContent = 'Enter the secret Company IT Verification Key for instant IT badge, or leave blank to request Org Admin approval.';
      $('reg-submit-btn').textContent = creating ? 'Create Organization & Verify Lead IT' : 'Register as Organization IT Personnel';
    }
  }

  async function bootAuth() {
    const urlParams = new URLSearchParams(window.location.search);
    const compCode = urlParams.get('companion');
    if (compCode) {
      openCompanionGuestModal(compCode);
    }

    const status = await api('/api/auth/status');
    if (status.user) {
      state.user = status.user;
      await enterWorkbench();
      return;
    }

    $('auth-gate').classList.remove('hidden');
    $('app-shell').classList.add('hidden');
    if (!status.hasRegisteredPersonnel) {
      switchAuthTab('register');
      $('auth-policy-note').textContent = 'No accounts registered yet. Choose Personal User or create your Organization / IT Bench to begin.';
    } else {
      switchAuthTab('login');
      $('auth-policy-note').textContent = `${status.registeredCount} registered account(s) active. Select Personal User or Organization Portal.`;
    }
    syncRegisterFormUI();
  }

  function switchAuthTab(tab) {
    document.querySelectorAll('.auth-tab').forEach((b) => b.classList.toggle('active', b.dataset.authTab === tab));
    $('login-form').classList.toggle('hidden', tab !== 'login');
    $('register-form').classList.toggle('hidden', tab !== 'register');
    $('verify-panel').classList.toggle('hidden', tab !== 'verify');
    $('login-error').classList.add('hidden');
    $('register-error').classList.add('hidden');
    if (tab === 'register') setRegisterStep(1);
  }

  function renderVerificationMatches(containerId, data) {
    const el = $(containerId);
    if (!data.found) {
      el.innerHTML = `<div class="item-card">${sevPill('critical')} <strong>Not Found / Not Registered:</strong> No registered organization personnel matched that query.</div>`;
      return;
    }
    el.innerHTML = data.matches.map((m) => `
      <div class="item-card" style="border-left: 4px solid ${m.itVerified ? 'var(--ok)' : 'var(--warn)'};">
        <div class="item-top">
          <span class="item-title">${esc(m.fullName)} (${esc(m.badgeId)})</span>
          ${m.itVerified ? '<span class="pill pill-ok">✓ VERIFIED COMPANY IT</span>' : `<span class="pill pill-warning">${esc(m.verificationStatus)}</span>`}
        </div>
        <div class="item-body">
          <strong>Organization:</strong> ${esc(m.orgName)} (${esc(m.orgCode)}) · <strong>Role:</strong> ${esc(m.role)}<br>
          <strong>Email:</strong> ${esc(m.email)}${m.verificationId ? ` · <strong>Verification ID:</strong> <code>${esc(m.verificationId)}</code>` : ''}
        </div>
      </div>
    `).join('');
  }

  function bindAuthEvents() {
    document.querySelectorAll('.auth-tab').forEach((btn) => btn.addEventListener('click', () => switchAuthTab(btn.dataset.authTab)));

    document.querySelectorAll('#login-group-pills .group-pill').forEach((p) => {
      p.addEventListener('click', () => {
        document.querySelectorAll('#login-group-pills .group-pill').forEach((x) => x.classList.remove('active'));
        p.classList.add('active');
        state.loginGroup = p.dataset.lgrp;
      });
    });

    document.querySelectorAll('#reg-profile-cards .profile-card').forEach((c) => {
      c.addEventListener('click', () => {
        document.querySelectorAll('#reg-profile-cards .profile-card').forEach((x) => x.classList.remove('active'));
        c.classList.add('active');
        state.regGroup = c.dataset.grp;
        state.regProfile = c.dataset.prof;
        syncRegisterFormUI();
      });
    });

    $('reg-next-btn').addEventListener('click', () => {
      syncRegisterFormUI();
      setRegisterStep(2);
    });
    $('reg-back-btn').addEventListener('click', () => setRegisterStep(1));

    document.querySelectorAll('[data-orgmode]').forEach((b) => {
      b.addEventListener('click', () => {
        document.querySelectorAll('[data-orgmode]').forEach((x) => x.classList.remove('active-chip'));
        b.classList.add('active-chip');
        state.regOrgMode = b.dataset.orgmode;
        syncRegisterFormUI();
      });
    });

    $('login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      $('login-error').classList.add('hidden');
      try {
        const res = await api('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({
            identifier: $('login-identifier').value,
            password: $('login-password').value,
            expectedGroup: state.loginGroup
          })
        });
        state.user = res.user;
        await enterWorkbench();
      } catch (err) {
        $('login-error').textContent = err.message;
        $('login-error').classList.remove('hidden');
      }
    });

    $('register-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      $('register-error').classList.add('hidden');
      try {
        const res = await api('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({
            accountGroup: state.regGroup,
            profileType: state.regProfile,
            orgMode: state.regOrgMode,
            fullName: $('reg-name').value,
            email: $('reg-email').value,
            department: $('reg-dept').value,
            password: $('reg-password').value,
            orgName: $('reg-org-name').value,
            orgSector: $('reg-org-sector').value,
            orgCode: state.regProfile === 'it_personnel' && state.regOrgMode === 'create'
              ? $('reg-org-code-new').value
              : $('reg-org-code-join').value,
            verifiedDomain: $('reg-org-domain').value,
            itVerifyKey: $('reg-it-key').value
          })
        });
        state.user = res.user;
        await enterWorkbench();
      } catch (err) {
        $('register-error').textContent = err.message;
        $('register-error').classList.remove('hidden');
      }
    });

    $('btn-pub-verify').addEventListener('click', async () => {
      const q = $('pub-ver-q').value;
      const org = $('pub-ver-org').value;
      const res = await api(`/api/verify/personnel?q=${encodeURIComponent(q)}&org=${encodeURIComponent(org)}`);
      renderVerificationMatches('pub-ver-results', res);
    });

    $('logout-btn').addEventListener('click', async () => {
      await api('/api/auth/logout', { method: 'POST' });
      if (state.sse) state.sse.close();
      state.user = null;
      location.reload();
    });
  }

  // ---- Secondary Device Companion Modal ----
  function openCompanionGuestModal(prefillCode = '') {
    $('companion-guest-modal').classList.remove('hidden');
    if (prefillCode) {
      $('comp-guest-code').value = prefillCode;
      loadCompanionGuestSession(prefillCode);
    }
  }

  async function loadCompanionGuestSession(code) {
    try {
      const res = await api(`/api/companion/sessions/${encodeURIComponent(code)}`);
      const s = res.session;
      $('comp-guest-info').innerHTML = `Target Device: <strong>${esc(s.targetModel)}</strong> (${esc(s.deviceCategory || 'Device')} · ${esc(s.platform)}) · Status: ${esc(s.status)}`;
      $('comp-guest-form').classList.remove('hidden');
    } catch (err) {
      $('comp-guest-info').textContent = err.message;
      $('comp-guest-form').classList.add('hidden');
    }
  }

  function bindCompanionGuestModal() {
    $('open-companion-guest').addEventListener('click', () => openCompanionGuestModal(''));
    $('comp-guest-close').addEventListener('click', () => $('companion-guest-modal').classList.add('hidden'));
    $('comp-guest-load').addEventListener('click', () => loadCompanionGuestSession($('comp-guest-code').value));
    document.querySelectorAll('#cg-presets .chip').forEach((ch) => {
      ch.addEventListener('click', () => {
        const [v, a, mode, led, ext] = ch.dataset.cg.split('|');
        $('cg-volts').value = v;
        $('cg-amps').value = a;
        $('cg-mode').value = mode;
        $('cg-led').value = led;
        $('cg-extmon').value = ext;
      });
    });
    $('comp-guest-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const code = $('comp-guest-code').value.trim();
      try {
        const res = await api(`/api/companion/sessions/${encodeURIComponent(code)}/submit`, {
          method: 'POST',
          body: JSON.stringify({
            submittedFrom: $('cg-from').value,
            usbDetectedMode: $('cg-mode').value,
            usbVoltageV: $('cg-volts').value,
            usbCurrentA: $('cg-amps').value,
            ledOrBeepCode: $('cg-led').value,
            externalMonitorState: $('cg-extmon').value,
            crashOrPanicText: $('cg-panic').value
          })
        });
        renderProbeOutput('comp-guest-result', res.record);
        showToast('Telemetry Sent', `Attached to ${code}`, 'success');
        if (state.user) await refreshState();
      } catch (err) {
        showToast('Submit Error', err.message, 'critical');
      }
    });
  }

  // ---- Role-Tailored Workbench Entry ----
  async function enterWorkbench() {
    $('auth-gate').classList.add('hidden');
    $('app-shell').classList.remove('hidden');

    const prof = effectiveProfile(state.user);
    const verifiedBadge = state.user.itVerified ? ' ✓ Verified IT' : '';
    $('user-name').textContent = state.user.fullName;
    $('user-role').textContent = `${state.user.role}${verifiedBadge}`;
    $('user-avatar').textContent = (state.user.fullName || 'T')[0].toUpperCase();

    $('sidebar-workspace-label').textContent = prof === 'user'
      ? 'Personal Self-Check'
      : prof === 'worker'
        ? `${state.user.orgName || 'Company'} · Staff`
        : `${state.user.orgName || 'IT'} · Verified Tech`;

    $('dash-profile-eyebrow').textContent = prof === 'user'
      ? 'PERSONAL DEVICE CHECKUP'
      : prof === 'worker'
        ? `WORKER WORKSTATION · ${state.user.orgName || 'ORG'}`
        : `VERIFIED IT WORKBENCH · ${state.user.orgName || 'ORG'}`;

    $('pending-it-banner').classList.toggle('hidden', state.user.verificationStatus !== 'Pending IT Verification');

    // Tailor sidebar & mobile bottom nav items strictly to the user's profile
    document.querySelectorAll('#nav-list .nav-item, #mobile-bottom-nav .mb-tab[data-roles]').forEach((btn) => {
      const allowed = (btn.dataset.roles || '').split(',');
      btn.classList.toggle('hidden', !allowed.includes(prof));
    });

    // Plain-English labels for Personal Users & Company Workers; full technical labels for Verified IT
    const isProIT = prof === 'it_personnel';
    const setNavText = (view, label) => {
      const el = document.querySelector(`#nav-list .nav-item[data-view="${view}"] span:last-child`);
      if (el) el.textContent = label;
    };
    if (!isProIT) {
      setNavText('hardware', 'PC Parts & Cooling');
      setNavText('companion', 'Fix Off / Black-Screen Device');
      setNavText('virus', 'Virus & Safety Check');
      setNavText('software', "Why Won't App Open?");
      setNavText('network', 'Wi-Fi & Lag Check');
      VIEW_META.hardware = ['PC Parts & Cooling', 'Check storage, graphics, fans & overheating'];
      VIEW_META.companion = ['Fix Off / Black-Screen Device', 'Check a dead laptop or phone using another device'];
      VIEW_META.virus = ['Virus & Safety Check', 'Scan for malware, suspicious apps & browser hijacks'];
      VIEW_META.software = ["Why Won't App Open?", 'Find out why an app fails to install or launch'];
      VIEW_META.network = ['Wi-Fi & Lag Check', 'Check if slow internet is freezing your device'];
    } else {
      setNavText('hardware', 'Hardware, GPU & Cooling');
      setNavText('companion', 'Dead Device Bridge');
      setNavText('virus', 'Virus & Security');
      setNavText('software', 'Software & Blockers');
      setNavText('network', 'Network & Lag Check');
      VIEW_META.hardware = ['Hardware, GPU & Cooling', 'Storage SMART, GPU TDR, thermal zones, network adapters & fault triage'];
      VIEW_META.companion = ['Dead / Switched-Off Device Bridge', 'Diagnose a powered-off laptop, desktop, or phone via USB/drive dock or another device'];
      VIEW_META.virus = ['Virus & Security Shield', 'Active threat detection, persistence keys & file integrity check'];
      VIEW_META.software = ['Software & App Blocker Lab', 'Diagnose why apps fail to install or run & audit local runtimes'];
      VIEW_META.network = ['Network & Lag Diagnostics', 'Detect whether the network is causing system lag, plus DNS/Ping/Ports/TLS'];
    }

    if (prof === 'worker') {
      $('nav-fleet-label').textContent = 'Report Issue to IT';
      $('nav-pers-label').textContent = 'Verify IT Personnel';
      $('fleet-devices-card').classList.add('hidden');
      $('admin-add-staff-card').classList.add('hidden');
      $('ticket-card-title').textContent = 'Report Issue to Company IT';
    } else {
      $('nav-fleet-label').textContent = 'Company & School IT';
      $('nav-pers-label').textContent = 'IT Verification & Staff';
      $('fleet-devices-card').classList.remove('hidden');
      $('admin-add-staff-card').classList.toggle('hidden', !(state.user.itVerified && ['Org Admin', 'IT Manager', 'Lead IT Admin'].includes(state.user.orgRole || state.user.role)));
      $('ticket-card-title').textContent = 'IT Repair Tickets';
    }

    switchView('dashboard');
    await refreshState();
    connectStream();
  }

  async function refreshState() {
    const data = await api('/api/state');
    state.user = data.user;
    state.personnel = data.personnel;
    state.organizations = data.organizations;
    state.devices = data.devices;
    state.diagnostics = data.diagnostics;
    state.alerts = data.alerts;
    state.tickets = data.tickets;
    state.notifications = data.notifications;
    state.companionSessions = data.companionSessions || [];
    if (data.telemetry) updateTelemetry(data.telemetry);
    renderAll();
  }

  function connectStream() {
    if (state.sse) state.sse.close();
    const sse = new EventSource('/api/stream');
    state.sse = sse;
    sse.addEventListener('telemetry', (e) => {
      try { updateTelemetry(JSON.parse(e.data)); } catch {}
    });
    sse.addEventListener('notifications', async (e) => {
      try {
        const payload = JSON.parse(e.data);
        updateNotifBadge(payload.unread);
        const full = await api('/api/state');
        state.notifications = full.notifications;
        state.alerts = full.alerts;
        state.diagnostics = full.diagnostics;
        state.devices = full.devices;
        state.tickets = full.tickets;
        state.companionSessions = full.companionSessions || [];
        renderDashboard();
        renderCompanionSessions();
        renderNotifications();
      } catch {}
    });
  }

  function updateTelemetry(t) {
    state.telemetry = t;
    $('top-cpu').textContent = `${t.cpuLoadPct}%`;
    $('top-ram').textContent = `${t.memPct}%`;
    $('sidebar-host-label').textContent = `${t.hostname} · Live`;
    $('dash-host-name').textContent = t.hostname;
    $('dash-host-spec').textContent = `${t.cpuModel} (${t.cpuCores} threads) · ${t.totalMemGB} GB RAM · ${t.arch} · IP: ${t.interfaces[0]?.address || 'Local'}`;
    $('spark-cpu-val').textContent = `${t.cpuLoadPct}%`;
    $('spark-ram-val').textContent = `${t.memPct}%`;
    $('spark-ram-gb').textContent = `${t.usedMemGB}/${t.totalMemGB} GB`;
    $('spark-uptime').textContent = fmtUptime(t.uptimeSeconds);

    state.cpuHistory.push(t.cpuLoadPct);
    state.ramHistory.push(t.memPct);
    if (state.cpuHistory.length > 28) state.cpuHistory.shift();
    if (state.ramHistory.length > 28) state.ramHistory.shift();
    renderSparkline();
  }

  function renderSparkline() {
    const toPoints = (arr) => {
      if (arr.length === 0) return '';
      if (arr.length === 1) return `0,${86 - arr[0] * 0.76} 320,${86 - arr[0] * 0.76}`;
      return arr.map((v, i) => `${((i / (arr.length - 1)) * 316 + 2).toFixed(1)},${(88 - Math.max(2, Math.min(100, v)) * 0.8).toFixed(1)}`).join(' ');
    };
    $('spark-cpu').setAttribute('points', toPoints(state.cpuHistory));
    $('spark-ram').setAttribute('points', toPoints(state.ramHistory));
  }

  function setMobileDrawer(open) {
    $('sidebar').classList.toggle('mobile-open', open);
    $('mobile-nav-backdrop').classList.toggle('hidden', !open);
  }

  function switchView(view) {
    state.activeView = view;
    document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
    document.querySelectorAll('#mobile-bottom-nav .mb-tab[data-view]').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
    const meta = VIEW_META[view] || ['TechPulse', ''];
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${view}`));
    $('view-title').textContent = meta[0];
    $('view-subtitle').textContent = meta[1];
    $('btn-back-dashboard').classList.toggle('hidden', view === 'dashboard');
    setMobileDrawer(false);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function bindNav() {
    document.querySelectorAll('.nav-item').forEach((btn) => btn.addEventListener('click', () => switchView(btn.dataset.view)));
    document.querySelectorAll('#mobile-bottom-nav .mb-tab[data-view]').forEach((btn) => btn.addEventListener('click', () => switchView(btn.dataset.view)));
    document.querySelectorAll('[data-jump]').forEach((btn) => btn.addEventListener('click', () => switchView(btn.dataset.jump)));
    $('btn-back-dashboard').addEventListener('click', () => switchView('dashboard'));
    $('mobile-menu-btn').addEventListener('click', () => setMobileDrawer(true));
    $('mb-more-btn').addEventListener('click', () => setMobileDrawer(true));
    $('mobile-drawer-close').addEventListener('click', () => setMobileDrawer(false));
    $('mobile-nav-backdrop').addEventListener('click', () => setMobileDrawer(false));
    $('mobile-signout-btn').addEventListener('click', () => $('logout-btn').click());
  }

  function renderAll() {
    renderDashboard();
    renderCompanionSessions();
    renderFleet();
    renderReports();
    renderPersonnel();
    renderNotifications();
  }

  function updateGauge(score, statusText) {
    const arc = $('dash-gauge-arc');
    const circ = 2 * Math.PI * 56;
    const val = typeof score === 'number' ? Math.max(0, Math.min(100, score)) : 0;
    arc.style.strokeDashoffset = String(circ - (val / 100) * circ);
    arc.style.stroke = val >= 85 ? 'var(--ok)' : val >= 60 ? 'var(--warn)' : val > 0 ? 'var(--crit)' : 'var(--primary)';
    $('dash-health-score').textContent = typeof score === 'number' ? score : '--';
    $('dash-health-status').textContent = statusText || 'Ready';
  }

  function renderDashboard() {
    const latest = state.diagnostics[0];
    if (latest) {
      updateGauge(latest.healthScore, latest.status);
      $('latest-diag-meta').textContent = `${latest.title} · ${fmtTime(latest.createdAt)} by ${latest.technicianName}`;
      $('latest-findings-list').innerHTML = (latest.findings || []).slice(0, 12).map((f) => `
        <div class="item-card">
          <div class="item-top"><span class="item-title">${esc(f.component)}</span>${sevPill(f.severity)}</div>
          <div class="item-body"><strong>${esc(f.status)}:</strong> ${esc(f.detail)}</div>
        </div>
      `).join('') || '<div class="empty-state">No findings yet.</div>';
    } else {
      updateGauge(null, 'Not Scanned');
      $('latest-findings-list').innerHTML = '<div class="empty-state">Click <strong>Run Full Smart Scan</strong> above to check Hardware, GPU, Cooling, Malware, Software &amp; Network Lag.</div>';
    }

    const openAlerts = state.alerts.filter((a) => a.status !== 'Resolved');
    $('kpi-alerts').textContent = openAlerts.length;
    $('kpi-devices').textContent = state.devices.length;
    $('kpi-scans').textContent = state.diagnostics.length;
    $('kpi-tickets').textContent = state.tickets.filter((t) => t.status !== 'Resolved').length;

    const filter = $('alert-filter').value;
    const filtered = state.alerts.filter((a) => (filter === 'Open' ? a.status !== 'Resolved' : filter === 'Resolved' ? a.status === 'Resolved' : true));
    $('alerts-list').innerHTML = filtered.length === 0
      ? '<div class="empty-state">No matching maintenance or health alerts.</div>'
      : filtered.map((a) => `
        <div class="item-card">
          <div class="item-top"><span class="item-title">${esc(a.title)}</span><div class="row-gap">${sevPill(a.severity)}<span class="pill pill-info">${esc(a.status)}</span></div></div>
          <div class="item-body">${esc(a.details)}<br><em>Fix: ${esc(a.recommendation || 'Inspect component')}</em></div>
          <div class="row-between compact-top">
            <span class="muted">${esc(a.deviceName)} · Seen ${a.occurrences || 1}x</span>
            <div class="row-gap">
              ${a.status === 'Open' ? `<button class="btn btn-outline btn-xs" data-alert-act="${a.id}|Acknowledged">Ack</button>` : ''}
              ${a.status !== 'Resolved' ? `<button class="btn btn-primary btn-xs" data-alert-act="${a.id}|Resolved">Resolve</button>` : ''}
            </div>
          </div>
        </div>
      `).join('');

    document.querySelectorAll('[data-alert-act]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const [id, status] = btn.dataset.alertAct.split('|');
        await api(`/api/alerts/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) });
        showToast('Alert Updated', `Marked as ${status}`, 'success');
        await refreshState();
      });
    });
  }

  function renderProbeOutput(containerId, record, extraHtml = '') {
    const findingsHtml = (record.findings || []).map((f) => `
      <div class="item-card">
        <div class="item-top"><span class="item-title">${esc(f.component)}</span>${sevPill(f.severity)}</div>
        <div class="item-body"><strong>${esc(f.status)}:</strong> ${esc(f.detail)}</div>
      </div>
    `).join('');
    const recsHtml = (record.recommendations || []).map((r) => `<li>${esc(r)}</li>`).join('');
    $(containerId).innerHTML = `
      <div class="item-card" style="margin-bottom:10px; border-left:4px solid var(--primary);">
        <div class="item-top"><span class="item-title">${esc(record.title)}</span><div class="row-gap">${sevPill(record.status)}<span class="pill pill-info">${record.healthScore}/100</span></div></div>
        <div class="item-body">${esc(record.summary)}</div>
      </div>
      <div class="stack-list">${findingsHtml}</div>
      ${recsHtml ? `<div class="item-card compact-top"><strong>Recommendations</strong><ul style="margin:6px 0 0 18px; padding:0;">${recsHtml}</ul></div>` : ''}
      ${extraHtml}
    `;
  }

  function renderCompanionSessions() {
    const el = $('companion-sessions-list');
    if (!el) return;
    el.innerHTML = state.companionSessions.length === 0
      ? '<div class="empty-state">No Companion Links created yet.</div>'
      : state.companionSessions.map((s) => {
        const link = `${location.origin}/?companion=${s.code}`;
        const latest = s.entries && s.entries[0];
        return `
          <div class="item-card">
            <div class="item-top"><span class="item-title">${esc(s.targetModel)} (${esc(s.platform)})</span><span class="pill pill-info">${esc(s.code)}</span></div>
            <div class="item-body">
              Status: <strong>${esc(s.status)}</strong> · Open on another device: <code>${esc(link)}</code>
              ${latest ? `<br><strong>Latest (${esc(latest.submittedFrom)}):</strong> ${latest.usbVoltageV ?? '?'}V / ${latest.usbCurrentA ?? '?'}A · ${esc(latest.usbDetectedMode || 'No USB mode')}` : ''}
            </div>
            <div class="row-gap compact-top">
              <button type="button" class="btn btn-outline btn-xs" data-open-comp="${esc(s.code)}">Enter Readings Now</button>
            </div>
          </div>
        `;
      }).join('');
    document.querySelectorAll('[data-open-comp]').forEach((b) => {
      b.addEventListener('click', () => openCompanionGuestModal(b.dataset.openComp));
    });
  }

  function bindDiagnostics() {
    $('alert-filter').addEventListener('change', renderDashboard);

    $('btn-full-scan').addEventListener('click', async () => {
      const btn = $('btn-full-scan');
      btn.disabled = true;
      $('full-scan-spin').classList.remove('hidden');
      $('scan-beam-wrap').classList.remove('hidden');
      try {
        const res = await api('/api/diagnose/full', { method: 'POST', body: JSON.stringify({}) });
        showToast('Full Smart Scan Complete', `Score: ${res.record.healthScore}/100 (${res.record.status})`, res.record.status === 'Healthy' ? 'success' : 'warning');
        await refreshState();
      } catch (err) {
        showToast('Scan Failed', err.message, 'critical');
      } finally {
        btn.disabled = false;
        $('full-scan-spin').classList.add('hidden');
        $('scan-beam-wrap').classList.add('hidden');
      }
    });

    $('btn-quick-lag').addEventListener('click', () => {
      switchView('network');
      executeLagCheck();
    });

    $('btn-hw-scan').addEventListener('click', async () => {
      const btn = $('btn-hw-scan');
      btn.disabled = true;
      btn.textContent = 'Probing Hardware...';
      try {
        const res = await api('/api/diagnose/hardware', { method: 'POST', body: JSON.stringify({}) });
        renderProbeOutput('hw-results', res.record);
        showToast('Hardware Probe Complete', `Score: ${res.record.healthScore}/100`, 'success');
        await refreshState();
      } catch (err) {
        showToast('Probe Error', err.message, 'critical');
      } finally {
        btn.disabled = false;
        btn.textContent = 'Run Hardware Probe';
      }
    });

    document.querySelectorAll('#sym-presets .chip').forEach((ch) => {
      ch.addEventListener('click', () => {
        const [cat, name, code, notes] = ch.dataset.sym.split('|');
        $('sym-category').value = cat;
        $('sym-name').value = name;
        $('sym-code').value = code;
        $('sym-notes').value = notes;
      });
    });

    $('symptom-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('/api/diagnose/symptoms', {
          method: 'POST',
          body: JSON.stringify({
            deviceCategory: $('sym-category').value,
            deviceName: $('sym-name').value,
            errorCode: $('sym-code').value,
            notes: $('sym-notes').value,
            symptoms: [$('sym-notes').value]
          })
        });
        renderProbeOutput('sym-results', res.record);
        await refreshState();
      } catch (err) { showToast('Error', err.message, 'critical'); }
    });

    $('btn-usb-probe').addEventListener('click', async () => {
      const btn = $('btn-usb-probe');
      btn.disabled = true;
      btn.textContent = 'Scanning USB Bus...';
      try {
        const res = await api('/api/companion/usb-probe', { method: 'POST', body: JSON.stringify({}) });
        const devs = res.usbDevices || [];
        const ext = res.extDisks || [];
        const devHtml = devs.map((d) => `
          <div class="item-card">
            <div class="item-top"><span class="item-title">${esc(d.name)}</span>${sevPill(d.errorCode ? 'warning' : 'ok')}</div>
            <div class="item-body"><strong>Interpretation:</strong> ${esc(d.interpretation)}<br><span class="muted">${esc(d.deviceId)}</span></div>
          </div>
        `).join('');
        const diskHtml = ext.map((dk) => `
          <div class="item-card">
            <div class="item-top"><span class="item-title">External USB Drive #${dk.Number}: ${esc(dk.FriendlyName)}</span>${sevPill(dk.HealthStatus === 'Healthy' ? 'ok' : 'warning')}</div>
            <div class="item-body">Health: <strong>${esc(dk.HealthStatus)}</strong> · Status: ${esc(dk.OperationalStatus)} · Size: ${dk.Size ? (dk.Size / 1e9).toFixed(0) + ' GB' : '?'}</div>
          </div>
        `).join('');

        $('usb-probe-results').innerHTML = (devs.length === 0 && ext.length === 0)
          ? `<div class="empty-state">No dead-device USB modes (DFU/EDL/ADB) or external laptop SSD USB docks detected.<br><span class="muted">If plugged in with 0.00A draw and zero USB detection, suspect charging port/USB-C PD IC, blown fuse, or main power rail short.</span></div>`
          : devHtml + diskHtml;
      } catch (err) {
        showToast('USB Probe Error', err.message, 'critical');
      } finally {
        btn.disabled = false;
        btn.textContent = 'Scan USB for Dead Device / Drive';
      }
    });

    $('companion-create-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('/api/companion/sessions', {
          method: 'POST',
          body: JSON.stringify({
            deviceCategory: $('comp-cat').value,
            targetModel: $('comp-model').value,
            platform: $('comp-plat').value,
            symptomSummary: $('comp-sym').value
          })
        });
        e.target.reset();
        showToast('Companion Code Created', res.session.code, 'success');
        await refreshState();
      } catch (err) { showToast('Error', err.message, 'critical'); }
    });

    $('btn-virus-scan').addEventListener('click', async () => {
      const btn = $('btn-virus-scan');
      btn.disabled = true;
      btn.textContent = 'Scanning...';
      try {
        const res = await api('/api/diagnose/virus', { method: 'POST', body: JSON.stringify({}) });
        renderProbeOutput('virus-results', res.record);
        await refreshState();
      } catch (err) { showToast('Scan Error', err.message, 'critical'); }
      finally { btn.disabled = false; btn.textContent = 'Run Security Scan'; }
    });

    $('file-inspect-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const syms = [...document.querySelectorAll('#malware-symptoms input:checked')].map((i) => i.value);
      const res = await api('/api/diagnose/inspect-file', { method: 'POST', body: JSON.stringify({ filePath: $('inspect-path').value, symptoms: syms }) });
      let html = '';
      if (res.fileInspection) {
        const f = res.fileInspection;
        html += f.error ? `<div class="item-card">${sevPill('warning')} ${esc(f.error)}</div>` : `<div class="item-card"><div class="item-top"><span class="item-title">${esc(f.fileName)}</span>${sevPill(f.riskLevel === 'High Risk' ? 'critical' : 'ok')}</div><div class="item-body">SHA-256: <code>${esc(f.sha256)}</code><br>${f.flags.map((x) => esc(x)).join('<br>') || 'No masquerade anomalies.'}</div></div>`;
      }
      if (res.symptomAnalysis?.length) {
        html += res.symptomAnalysis.map((s) => `<div class="item-card compact-top"><strong>${esc(s.type)}:</strong> ${esc(s.action)}</div>`).join('');
      }
      $('file-inspect-results').innerHTML = html || '<div class="empty-state">Provide a file path or check symptoms above.</div>';
    });

    document.querySelectorAll('#blk-presets .chip').forEach((ch) => {
      ch.addEventListener('click', () => {
        const [plat, errMsg] = ch.dataset.blk.split('|');
        $('blk-platform').value = plat;
        $('blk-error').value = errMsg;
        if (!$('blk-app').value) $('blk-app').value = 'Target Package';
      });
    });

    $('blocker-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('/api/diagnose/app-blocker', {
          method: 'POST',
          body: JSON.stringify({
            appName: $('blk-app').value,
            platform: $('blk-platform').value,
            errorInput: $('blk-error').value,
            minRamGB: $('blk-ram').value,
            minDiskGB: $('blk-disk').value,
            requiredPort: $('blk-port').value,
            installerPath: $('blk-path').value
          })
        });
        renderProbeOutput('blocker-results', res.record);
        await refreshState();
      } catch (err) { showToast('Error', err.message, 'critical'); }
    });

    $('btn-sw-scan').addEventListener('click', async () => {
      const btn = $('btn-sw-scan');
      btn.disabled = true;
      try {
        const res = await api('/api/diagnose/software', { method: 'POST', body: JSON.stringify({}) });
        renderProbeOutput('sw-results', res.record);
        await refreshState();
      } catch (err) { showToast('Error', err.message, 'critical'); }
      finally { btn.disabled = false; }
    });

    async function executeLagCheck() {
      const btn = $('btn-lag-scan');
      btn.disabled = true;
      btn.textContent = 'Analyzing...';
      try {
        const res = await api('/api/diagnose/lag-cause', { method: 'POST', body: JSON.stringify({ targetHost: $('lag-host').value }) });
        renderProbeOutput('lag-results', res.record);
        showToast('Lag Verdict Ready', res.verdict, res.record.healthScore >= 80 ? 'success' : 'warning');
        await refreshState();
      } catch (err) { showToast('Error', err.message, 'critical'); }
      finally { btn.disabled = false; btn.textContent = 'Detect Lag Cause'; }
    }

    $('lag-form').addEventListener('submit', (e) => {
      e.preventDefault();
      executeLagCheck();
    });

    $('network-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const btn = $('btn-net-scan');
      btn.disabled = true;
      btn.textContent = 'Probing...';
      try {
        const ports = $('net-ports').value.split(',').map((s) => Number(s.trim())).filter(Boolean);
        const res = await api('/api/diagnose/network', {
          method: 'POST',
          body: JSON.stringify({ targetHost: $('net-host').value, ports, includeTrace: $('net-trace').checked })
        });
        const traceHtml = res.record.metrics?.traceOutput ? `<div class="code-block">${esc(res.record.metrics.traceOutput)}</div>` : '';
        renderProbeOutput('net-results', res.record, traceHtml);
        await refreshState();
      } catch (err) { showToast('Error', err.message, 'critical'); }
      finally { btn.disabled = false; btn.textContent = 'Run Network Probe'; }
    });
  }

  function renderFleet() {
    const org = state.organizations[0];
    const banner = $('org-credentials-banner');
    if (org) {
      banner.classList.remove('hidden');
      banner.innerHTML = `
        <div class="row-between">
          <div>
            <span class="eyebrow">${esc(org.sector)} WORKSPACE</span>
            <h4>${esc(org.name)} · Org Code: <code>${esc(org.orgCode)}</code></h4>
          </div>
          ${org.itVerifyKey ? `<div><span class="muted">Secret IT Verification Key (IT Admins only):</span> <code>${esc(org.itVerifyKey)}</code></div>` : `<span class="pill pill-info">Worker Member</span>`}
        </div>
      `;
    } else {
      banner.classList.add('hidden');
    }

    const devSel = $('tkt-device');
    const prevDev = devSel.value;
    devSel.innerHTML = `<option value="">General Bench</option>` + state.devices.map((d) => `<option value="${d.id}">${esc(d.name)} (${esc(d.deviceType)})</option>`).join('');
    devSel.value = prevDev;

    $('devices-list').innerHTML = state.devices.length === 0
      ? '<div class="empty-state">No devices enrolled yet.</div>'
      : state.devices.map((d) => `<div class="item-card"><div class="item-top"><span class="item-title">${esc(d.name)} (${esc(d.deviceType)})</span>${sevPill(d.status || 'Ready')}</div><div class="item-body">${esc(d.os)} · ${esc(d.location)}</div></div>`).join('');

    const canResolve = effectiveProfile(state.user) === 'it_personnel';
    $('tickets-list').innerHTML = state.tickets.length === 0
      ? '<div class="empty-state">No IT tickets yet.</div>'
      : state.tickets.map((t) => `
        <div class="item-card">
          <div class="item-top"><span class="item-title">${esc(t.title)}</span><div class="row-gap">${sevPill(t.priority === 'Critical' ? 'critical' : 'info')}<span class="pill pill-info">${esc(t.status)}</span></div></div>
          <div class="item-body">${esc(t.deviceName)} · Opened by ${esc(t.createdBy)}<br>${esc(t.description || '')}</div>
          ${canResolve && t.status !== 'Resolved' ? `<div class="row-gap compact-top"><button class="btn btn-primary btn-xs" data-tkt="${t.id}|Resolved">Mark Resolved</button></div>` : ''}
        </div>
      `).join('');

    document.querySelectorAll('[data-tkt]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const [id, status] = btn.dataset.tkt.split('|');
        await api(`/api/tickets/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) });
        await refreshState();
      });
    });
  }

  function bindFleetForms() {
    $('device-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      await api('/api/devices', { method: 'POST', body: JSON.stringify({ name: $('dev-name').value, deviceType: $('dev-type').value, os: $('dev-os').value, location: $('dev-loc').value }) });
      e.target.reset();
      await refreshState();
    });

    $('ticket-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const devId = $('tkt-device').value;
      const dev = state.devices.find((d) => d.id === devId);
      await api('/api/tickets', { method: 'POST', body: JSON.stringify({ title: $('tkt-title').value, deviceId: devId || null, deviceName: dev ? dev.name : 'General Bench', priority: $('tkt-priority').value, description: $('tkt-desc').value }) });
      e.target.reset();
      showToast('Ticket Submitted', 'Sent to Organization IT Desk', 'success');
      await refreshState();
    });
  }

  function renderReports() {
    const q = ($('report-search').value || '').toLowerCase();
    const cat = $('report-cat-filter').value;
    const list = state.diagnostics.filter((r) => (cat === 'All' || r.category === cat) && (!q || `${r.title} ${r.deviceName} ${r.technicianName} ${r.summary}`.toLowerCase().includes(q)));

    $('reports-list').innerHTML = list.length === 0
      ? '<div class="empty-state">No diagnostic reports yet.</div>'
      : list.map((r) => `
        <div class="item-card">
          <div class="item-top"><span class="item-title">${esc(r.title)}</span><div class="row-gap"><span class="pill pill-info">${esc(r.category)}</span>${sevPill(r.status)}<strong>${r.healthScore}/100</strong></div></div>
          <div class="item-body">${esc(r.summary)}</div>
          <div class="row-between compact-top">
            <span class="muted">Operator: ${esc(r.technicianName)} (${esc(r.technicianBadge)}) ${r.technicianVerifiedIT ? '· ✓ Verified IT' : ''} · ${fmtTime(r.createdAt)}</span>
            <div class="row-gap">
              <button class="btn btn-outline btn-xs" data-view-rep="${r.id}">Inspect</button>
              <a class="btn btn-ghost btn-xs" href="/api/reports/${r.id}/export?format=md">MD</a>
              <a class="btn btn-ghost btn-xs" href="/api/reports/${r.id}/export?format=html" target="_blank">HTML</a>
            </div>
          </div>
        </div>
      `).join('');

    document.querySelectorAll('[data-view-rep]').forEach((b) => b.addEventListener('click', () => openReportModal(b.dataset.viewRep)));
  }

  function openReportModal(id) {
    const r = state.diagnostics.find((d) => d.id === id);
    if (!r) return;
    $('modal-report-cat').textContent = `${r.category} · ${r.id}`;
    $('modal-report-title').textContent = r.title;
    $('modal-report-body').innerHTML = `
      <p><strong>Device:</strong> ${esc(r.deviceName)} · <strong>Score:</strong> ${r.healthScore}/100 (${esc(r.status)})</p>
      <p><strong>Operator:</strong> ${esc(r.technicianName)} ${r.technicianVerifiedIT ? '· ✓ Verified IT Personnel' : ''} · ${fmtTime(r.createdAt)}</p>
      <div class="stack-list compact-top">${(r.findings || []).map((f) => `<div class="item-card"><div class="item-top"><span class="item-title">${esc(f.component)}</span>${sevPill(f.severity)}</div><div class="item-body"><strong>${esc(f.status)}:</strong> ${esc(f.detail)}</div></div>`).join('')}</div>
    `;
    $('modal-report-foot').innerHTML = `<a class="btn btn-primary btn-sm" href="/api/reports/${r.id}/export?format=html" target="_blank">Open Printable HTML</a>`;
    $('report-modal').classList.remove('hidden');
  }

  function renderPersonnel() {
    const isAdmin = state.user?.itVerified && ['Org Admin', 'IT Manager', 'Lead IT Admin'].includes(state.user.orgRole || state.user.role);
    $('personnel-list').innerHTML = state.personnel.map((p) => `
      <div class="item-card">
        <div class="item-top">
          <span class="item-title">${esc(p.fullName)} (${esc(p.badgeId)})</span>
          <div class="row-gap">
            ${p.itVerified ? `<span class="pill pill-ok">✓ Verified IT · ${esc(p.verificationId || '')}</span>` : `<span class="pill pill-warning">${esc(p.verificationStatus)}</span>`}
          </div>
        </div>
        <div class="item-body">${esc(p.email)} · ${esc(p.role)}</div>
        ${isAdmin && p.id !== state.user.id ? `
          <div class="row-gap compact-top">
            ${!p.itVerified ? `<button class="btn btn-primary btn-xs" data-ver-act="${p.id}|true">Verify as Company IT</button>` : `<button class="btn btn-outline btn-xs" data-ver-act="${p.id}|false">Revoke IT Badge</button>`}
          </div>
        ` : ''}
      </div>
    `).join('');

    document.querySelectorAll('[data-ver-act]').forEach((b) => {
      b.addEventListener('click', async () => {
        const [id, approveStr] = b.dataset.verAct.split('|');
        try {
          await api(`/api/personnel/${id}/verify`, { method: 'PATCH', body: JSON.stringify({ approve: approveStr === 'true' }) });
          showToast('Verification Updated', approveStr === 'true' ? 'IT Badge granted' : 'IT Badge revoked', 'success');
          await refreshState();
        } catch (err) { showToast('Error', err.message, 'critical'); }
      });
    });
  }

  function bindPersonnelAndMisc() {
    $('report-search').addEventListener('input', renderReports);
    $('report-cat-filter').addEventListener('change', renderReports);
    $('modal-close').addEventListener('click', () => $('report-modal').classList.add('hidden'));

    $('btn-inapp-verify').addEventListener('click', async () => {
      const res = await api(`/api/verify/personnel?q=${encodeURIComponent($('inapp-ver-q').value)}&org=${encodeURIComponent($('inapp-ver-org').value)}`);
      renderVerificationMatches('inapp-ver-results', res);
    });

    $('admin-register-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const org = state.organizations[0];
      try {
        const res = await api('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({
            accountGroup: 'organization',
            profileType: $('adm-reg-prof').value,
            orgMode: 'join',
            orgCode: org ? org.orgCode : '',
            orgId: org ? org.id : '',
            fullName: $('adm-reg-name').value,
            email: $('adm-reg-email').value,
            password: $('adm-reg-password').value
          })
        });
        e.target.reset();
        $('adm-reg-msg').textContent = `Registered ${res.user.fullName} (${res.user.verificationStatus}).`;
        await refreshState();
      } catch (err) { $('adm-reg-msg').textContent = err.message; }
    });
  }

  function updateNotifBadge(unread) {
    const badge = $('notif-badge');
    badge.textContent = unread;
    badge.classList.toggle('hidden', unread <= 0);
    $('notif-unread-text').textContent = `${unread} unread`;
  }

  function renderNotifications() {
    const unread = state.notifications.filter((n) => !n.read).length;
    updateNotifBadge(unread);
    $('notif-list').innerHTML = state.notifications.length === 0
      ? '<div class="empty-state">No notifications yet.</div>'
      : state.notifications.map((n) => `
        <div class="item-card ${n.read ? '' : 'notif-unread'}" data-notif-jump="${n.targetView || 'dashboard'}">
          <div class="item-top"><span class="item-title">${esc(n.title)}</span>${sevPill(n.severity)}</div>
          <div class="item-body">${esc(n.message)}</div>
        </div>
      `).join('');
    document.querySelectorAll('[data-notif-jump]').forEach((c) => c.addEventListener('click', () => { switchView(c.dataset.notifJump); $('notif-drawer').classList.add('hidden'); }));
  }

  function bindNotificationsAndCmd() {
    $('notif-toggle').addEventListener('click', () => $('notif-drawer').classList.toggle('hidden'));
    $('notif-close').addEventListener('click', () => $('notif-drawer').classList.add('hidden'));
    $('notif-mark-all').addEventListener('click', async () => {
      await api('/api/notifications/read', { method: 'POST', body: JSON.stringify({ ids: 'all' }) });
      await refreshState();
    });

    const openCmd = () => {
      const prof = effectiveProfile(state.user);
      const allCmds = [
        { label: 'Run Full Smart Scan', roles: 'user,worker,it_personnel', action: () => { switchView('dashboard'); $('btn-full-scan').click(); } },
        { label: 'Check If Network Is Causing System Lag', roles: 'user,worker,it_personnel', action: () => { switchView('network'); $('btn-lag-scan').click(); } },
        { label: 'Dead / Switched-Off Device Bridge (Laptop / PC / Phone)', roles: 'user,worker,it_personnel', action: () => switchView('companion') },
        { label: 'Probe Hardware, GPU, Cooling & Network Adapters', roles: 'user,it_personnel', action: () => { switchView('hardware'); $('btn-hw-scan').click(); } },
        { label: 'Verify Company IT Personnel Identity', roles: 'worker,it_personnel', action: () => switchView('personnel') },
        { label: 'Diagnose App Install / Launch Blocker', roles: 'user,worker,it_personnel', action: () => switchView('software') }
      ].filter((c) => c.roles.split(',').includes(prof));

      const renderCmds = (q = '') => {
        const filtered = allCmds.filter((c) => c.label.toLowerCase().includes(q.toLowerCase()));
        $('cmd-list').innerHTML = filtered.map((c, idx) => `<button class="cmd-item" data-cmd-idx="${idx}">${esc(c.label)}<span class="muted">Enter</span></button>`).join('');
        document.querySelectorAll('[data-cmd-idx]').forEach((el) => el.addEventListener('click', () => { $('cmd-modal').classList.add('hidden'); filtered[Number(el.dataset.cmdIdx)].action(); }));
      };
      $('cmd-modal').classList.remove('hidden');
      $('cmd-input').value = '';
      renderCmds('');
      $('cmd-input').oninput = (e) => renderCmds(e.target.value);
      $('cmd-input').focus();
    };

    $('open-cmd-btn').addEventListener('click', openCmd);
    $('cmd-modal').addEventListener('click', (e) => { if (e.target === $('cmd-modal')) $('cmd-modal').classList.add('hidden'); });
    window.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); if (state.user) openCmd(); }
      else if (e.key === 'Escape') { $('cmd-modal').classList.add('hidden'); $('report-modal').classList.add('hidden'); $('notif-drawer').classList.add('hidden'); }
    });
  }

  initTheme();
  bindAuthEvents();
  bindCompanionGuestModal();
  bindNav();
  bindDiagnostics();
  bindFleetForms();
  bindPersonnelAndMisc();
  bindNotificationsAndCmd();
  bootAuth().catch((err) => showToast('Startup Error', err.message, 'critical'));
})();
