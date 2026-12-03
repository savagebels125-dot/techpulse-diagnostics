const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = path.join(__dirname, '..', 'data');
const DB_PATH = path.join(DATA_DIR, 'db.json');

const DEFAULT_DB = {
  personnel: [],
  sessions: [],
  organizations: [],
  devices: [],
  diagnostics: [],
  alerts: [],
  tickets: [],
  notifications: [],
  companionSessions: []
};

function ensureDb() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DB_PATH)) fs.writeFileSync(DB_PATH, JSON.stringify(DEFAULT_DB, null, 2), 'utf8');
}

function readDb() {
  ensureDb();
  try {
    const parsed = JSON.parse(fs.readFileSync(DB_PATH, 'utf8'));
    return {
      personnel: Array.isArray(parsed.personnel) ? parsed.personnel : [],
      sessions: Array.isArray(parsed.sessions) ? parsed.sessions : [],
      organizations: Array.isArray(parsed.organizations) ? parsed.organizations : [],
      devices: Array.isArray(parsed.devices) ? parsed.devices : [],
      diagnostics: Array.isArray(parsed.diagnostics) ? parsed.diagnostics : [],
      alerts: Array.isArray(parsed.alerts) ? parsed.alerts : [],
      tickets: Array.isArray(parsed.tickets) ? parsed.tickets : [],
      notifications: Array.isArray(parsed.notifications) ? parsed.notifications : [],
      companionSessions: Array.isArray(parsed.companionSessions) ? parsed.companionSessions : []
    };
  } catch {
    return structuredClone(DEFAULT_DB);
  }
}

function writeDb(db) {
  ensureDb();
  const tmpPath = DB_PATH + '.tmp';
  fs.writeFileSync(tmpPath, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmpPath, DB_PATH);
}

function uid(prefix = 'id') {
  return `${prefix}_${crypto.randomBytes(5).toString('hex')}`;
}

function hashPassword(password, existingSalt) {
  const salt = existingSalt || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash: derived };
}

function verifyPassword(password, salt, expectedHash) {
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHash, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function sanitizeUser(user, db = null) {
  if (!user) return null;
  const { passwordHash, salt, ...safe } = user;
  if (db && safe.orgId) {
    const org = db.organizations.find((o) => o.id === safe.orgId);
    if (org) {
      safe.orgName = org.name;
      safe.orgCode = org.orgCode;
      safe.orgSector = org.sector;
    }
  }
  return safe;
}

function sanitizeOrg(org, includeSecret = false) {
  if (!org) return null;
  if (includeSecret) return { ...org };
  const { itVerifyKey, ...pub } = org;
  return pub;
}

function getAuthStatus() {
  const db = readDb();
  return {
    hasRegisteredPersonnel: db.personnel.length > 0,
    registeredCount: db.personnel.length,
    organizations: db.organizations.map((o) => sanitizeOrg(o, false))
  };
}

function addNotification(db, { title, message, severity = 'info', category = 'system', targetView = 'dashboard', orgId = null, userId = null }) {
  const notif = {
    id: uid('notif'),
    title,
    message,
    severity,
    category,
    orgId,
    userId,
    read: false,
    createdAt: new Date().toISOString(),
    targetView
  };
  db.notifications.unshift(notif);
  if (db.notifications.length > 150) db.notifications = db.notifications.slice(0, 150);
  return notif;
}

/**
 * Registers an account under one of the 2 main groups (and 3 user experiences):
 * 1) accountGroup: 'personal' -> profileType: 'user' (Personal User)
 * 2) accountGroup: 'organization' ->
 *    - profileType: 'worker' (Company Worker inside an existing Organization)
 *    - profileType: 'it_personnel' (IT Personnel / Technician inside an Organization, or creating a new Company / Independent Repair Shop)
 */
function registerAccount(input, createdBy = null) {
  const db = readDb();
  const fullName = String(input.fullName || '').trim();
  const email = String(input.email || '').trim().toLowerCase();
  const badgeId = String(input.badgeId || '').trim().toUpperCase();
  const password = String(input.password || '');
  const accountGroup = input.accountGroup === 'personal' ? 'personal' : 'organization';

  if (fullName.length < 2) throw new Error('Full name must be at least 2 characters.');
  if (!email.includes('@') || email.length < 5) throw new Error('Valid email address is required.');
  if (password.length < 6) throw new Error('Password must be at least 6 characters.');

  const duplicate = db.personnel.find(
    (p) => p.email.toLowerCase() === email || (badgeId && p.badgeId === badgeId)
  );
  if (duplicate) {
    throw new Error('An account with this email or badge ID is already registered.');
  }

  let profileType = 'user';
  let role = 'Personal User';
  let orgId = null;
  let orgRole = null;
  let itVerified = false;
  let verificationStatus = 'Standard Account';
  let verificationId = null;
  let department = String(input.department || '').trim();

  if (accountGroup === 'personal') {
    profileType = 'user';
    role = 'Personal User';
    department = department || 'Personal Device';
  } else {
    profileType = input.profileType === 'worker' ? 'worker' : 'it_personnel';
    const orgMode = input.orgMode || (input.orgCode ? 'join' : 'create');

    if (profileType === 'worker') {
      // Workers must join an existing Organization using its Org Code
      const code = String(input.orgCode || '').trim().toUpperCase();
      const org = db.organizations.find((o) => o.orgCode === code || o.id === input.orgId);
      if (!org) {
        throw new Error('Valid Organization Code is required for Company Workers.');
      }
      orgId = org.id;
      orgRole = 'Worker';
      role = 'Company Worker';
      itVerified = false;
      verificationStatus = 'Company Worker (Non-IT)';
      department = department || org.name;
    } else {
      // IT Personnel / Technician under Organization group
      if (orgMode === 'create') {
        const orgName = String(input.orgName || '').trim();
        if (orgName.length < 2) {
          throw new Error('Organization / Hardware Company / Repair Bench name is required.');
        }
        const sector = ['Hardware Company', 'Business', 'School', 'Independent Repair'].includes(input.orgSector)
          ? input.orgSector
          : 'Hardware Company';
        const newOrgCode = String(input.orgCode || '').trim().toUpperCase() || `ORG-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
        if (db.organizations.some((o) => o.orgCode === newOrgCode)) {
          throw new Error(`Organization code ${newOrgCode} already exists. Choose another or join it.`);
        }
        const itVerifyKey = `ITK-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
        const verifiedDomain = String(input.verifiedDomain || '').trim().toLowerCase().replace(/^@/, '');

        const newOrg = {
          id: uid('org'),
          name: orgName,
          sector,
          orgCode: newOrgCode,
          siteCode: newOrgCode,
          itVerifyKey,
          verifiedDomain,
          contactInfo: String(input.contactInfo || email).trim(),
          createdAt: new Date().toISOString(),
          createdBy: fullName
        };
        db.organizations.unshift(newOrg);

        orgId = newOrg.id;
        orgRole = 'Org Admin';
        role = sector === 'Independent Repair' ? 'Independent IT Technician' : 'Lead IT Admin';
        itVerified = true;
        verificationStatus = 'Verified IT Personnel';
        verificationId = `VER-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
        department = department || `${orgName} IT`;
      } else {
        // Joining an existing organization as IT Personnel -> MUST verify!
        const code = String(input.orgCode || '').trim().toUpperCase();
        const org = db.organizations.find((o) => o.orgCode === code || o.id === input.orgId);
        if (!org) {
          throw new Error('Organization not found. Check the Company Org Code.');
        }
        orgId = org.id;
        const providedKey = String(input.itVerifyKey || '').trim().toUpperCase();
        const domainMatch = !org.verifiedDomain || email.endsWith(`@${org.verifiedDomain}`);

        const adminCreating = createdBy && createdBy.orgId === org.id && createdBy.itVerified && ['Org Admin', 'IT Manager', 'Admin'].includes(createdBy.orgRole || createdBy.role);
        const keyValid = providedKey && providedKey === org.itVerifyKey;

        if ((keyValid && domainMatch) || adminCreating) {
          itVerified = true;
          verificationStatus = 'Verified IT Personnel';
          verificationId = `VER-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
          orgRole = input.role === 'Org Admin' ? 'Org Admin' : 'Verified Technician';
          role = input.role && ['Lead Technician', 'IT Manager', 'Technician', 'Org Admin'].includes(input.role)
            ? input.role
            : 'Verified IT Technician';
        } else {
          // Pending verification: cannot access IT privileges until verified by company Admin!
          itVerified = false;
          verificationStatus = 'Pending IT Verification';
          orgRole = 'Pending IT';
          role = 'Unverified IT Applicant';
        }
        department = department || `${org.name} IT`;
      }
    }
  }

  const { salt, hash } = hashPassword(password);
  const user = {
    id: uid('acct'),
    fullName,
    email,
    badgeId: badgeId || `${profileType === 'user' ? 'USR' : profileType === 'worker' ? 'WRK' : 'TECH'}-${String(db.personnel.length + 1).padStart(3, '0')}`,
    accountGroup,
    profileType, // 'user' | 'worker' | 'it_personnel'
    role,
    orgId,
    orgRole,
    itVerified,
    verificationStatus,
    verificationId,
    department,
    status: 'Active',
    registeredAt: new Date().toISOString(),
    lastLoginAt: null,
    registeredBy: createdBy ? createdBy.fullName : 'Self-Registration',
    salt,
    passwordHash: hash
  };

  db.personnel.push(user);

  addNotification(db, {
    title: itVerified ? 'Verified IT Personnel Registered' : 'Account Registered',
    message: `${user.fullName} (${user.role} · ${user.verificationStatus}) joined${orgId ? ' organization workspace' : ''}.`,
    severity: verificationStatus === 'Pending IT Verification' ? 'warning' : 'info',
    category: 'personnel',
    orgId,
    targetView: 'personnel'
  });

  writeDb(db);
  return sanitizeUser(user, db);
}

function loginAccount({ identifier, password, expectedGroup }) {
  const db = readDb();
  const key = String(identifier || '').trim().toLowerCase();
  const user = db.personnel.find(
    (p) => p.email.toLowerCase() === key || p.badgeId.toLowerCase() === key || (p.verificationId && p.verificationId.toLowerCase() === key)
  );
  if (!user) throw new Error('Account not found. All users and personnel must register first.');
  if (user.status !== 'Active') throw new Error('This account is suspended.');
  if (!verifyPassword(String(password || ''), user.salt, user.passwordHash)) {
    throw new Error('Invalid email/badge ID or password.');
  }
  if (expectedGroup && expectedGroup !== 'any') {
    if (expectedGroup === 'personal' && user.accountGroup !== 'personal') {
      throw new Error('This is an Organization account. Please sign in under the Organization portal.');
    }
    if (expectedGroup === 'organization' && user.accountGroup !== 'organization') {
      throw new Error('This is a Personal User account. Please sign in under the Personal User portal.');
    }
  }

  const token = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  const expiresAt = new Date(now + 24 * 60 * 60 * 1000).toISOString();

  db.sessions = db.sessions.filter((s) => new Date(s.expiresAt).getTime() > now);
  db.sessions.push({ token, userId: user.id, createdAt: new Date(now).toISOString(), expiresAt });
  user.lastLoginAt = new Date(now).toISOString();
  writeDb(db);

  return { token, expiresAt, user: sanitizeUser(user, db) };
}

function getSessionUser(token) {
  if (!token) return null;
  const db = readDb();
  const now = Date.now();
  const session = db.sessions.find((s) => s.token === token && new Date(s.expiresAt).getTime() > now);
  if (!session) return null;
  const user = db.personnel.find((p) => p.id === session.userId && p.status === 'Active');
  return sanitizeUser(user, db);
}

function logoutSession(token) {
  if (!token) return;
  const db = readDb();
  db.sessions = db.sessions.filter((s) => s.token !== token);
  writeDb(db);
}

function verifyPersonnelAccess(targetId, { approve, role }, actor) {
  const db = readDb();
  const target = db.personnel.find((p) => p.id === targetId);
  if (!target) throw new Error('Personnel record not found.');
  if (actor.orgId && target.orgId !== actor.orgId) {
    throw new Error('You can only verify personnel within your own organization.');
  }
  if (!actor.itVerified || !['Org Admin', 'IT Manager', 'Admin'].includes(actor.orgRole || actor.role)) {
    throw new Error('Only a verified Organization Admin can approve or revoke IT Personnel verification.');
  }

  if (approve === true) {
    target.profileType = 'it_personnel';
    target.itVerified = true;
    target.verificationStatus = 'Verified IT Personnel';
    target.verificationId = target.verificationId || `VER-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    target.orgRole = role === 'Org Admin' ? 'Org Admin' : 'Verified Technician';
    target.role = role || 'Verified IT Technician';
    target.verifiedBy = actor.fullName;
    target.verifiedAt = new Date().toISOString();
  } else if (approve === false) {
    target.itVerified = false;
    target.verificationStatus = 'Verification Revoked (Worker Only)';
    target.orgRole = 'Worker';
    target.role = 'Company Worker';
    target.profileType = 'worker';
  }

  addNotification(db, {
    title: approve ? 'IT Personnel Verified' : 'IT Verification Revoked',
    message: `${target.fullName} updated by ${actor.fullName} -> ${target.verificationStatus}`,
    severity: approve ? 'success' : 'warning',
    category: 'personnel',
    orgId: target.orgId,
    targetView: 'personnel'
  });

  writeDb(db);
  return sanitizeUser(target, db);
}

function updatePersonnelStatus(id, { status, role }, actor) {
  const db = readDb();
  const target = db.personnel.find((p) => p.id === id);
  if (!target) throw new Error('Personnel record not found.');
  if (actor.orgId && target.orgId !== actor.orgId) {
    throw new Error('Cross-organization edits are forbidden.');
  }
  if (status && ['Active', 'Suspended'].includes(status)) {
    if (status === 'Suspended' && target.orgRole === 'Org Admin') {
      const admins = db.personnel.filter((p) => p.orgId === target.orgId && p.orgRole === 'Org Admin' && p.status === 'Active');
      if (admins.length <= 1) throw new Error('Cannot suspend the only active Org Admin.');
    }
    target.status = status;
  }
  if (role && target.itVerified) {
    target.role = role;
  }
  writeDb(db);
  return sanitizeUser(target, db);
}

function lookupVerification(query, orgCodeFilter = '') {
  const db = readDb();
  const q = String(query || '').trim().toLowerCase();
  if (!q) return { found: false, matches: [] };

  let orgFilterId = null;
  if (orgCodeFilter && orgCodeFilter.trim()) {
    const org = db.organizations.find(
      (o) => o.orgCode.toLowerCase() === orgCodeFilter.trim().toLowerCase() || o.name.toLowerCase().includes(orgCodeFilter.trim().toLowerCase())
    );
    if (org) orgFilterId = org.id;
  }

  const matches = db.personnel
    .filter((p) => p.accountGroup === 'organization')
    .filter((p) => !orgFilterId || p.orgId === orgFilterId)
    .filter((p) =>
      p.email.toLowerCase() === q ||
      p.badgeId.toLowerCase() === q ||
      (p.verificationId && p.verificationId.toLowerCase() === q) ||
      p.fullName.toLowerCase().includes(q)
    )
    .map((p) => {
      const s = sanitizeUser(p, db);
      return {
        fullName: s.fullName,
        badgeId: s.badgeId,
        email: s.email,
        orgName: s.orgName || 'Unknown Org',
        orgCode: s.orgCode || '',
        orgSector: s.orgSector || '',
        profileType: s.profileType,
        role: s.role,
        itVerified: Boolean(s.itVerified),
        verificationStatus: s.verificationStatus,
        verificationId: s.verificationId || null,
        status: s.status
      };
    });

  return { found: matches.length > 0, matches };
}

function listScopedState(user) {
  const db = readDb();
  const isPersonal = user.accountGroup === 'personal';
  const orgId = user.orgId;

  const personnel = isPersonal
    ? [sanitizeUser(user, db)]
    : db.personnel.filter((p) => p.orgId === orgId).map((p) => sanitizeUser(p, db));

  const organizations = isPersonal
    ? []
    : db.organizations
        .filter((o) => o.id === orgId)
        .map((o) => sanitizeOrg(o, Boolean(user.itVerified && ['Org Admin', 'IT Manager', 'Lead IT Admin'].includes(user.orgRole || user.role))));

  const filterByScope = (item) => {
    if (isPersonal) return item.ownerUserId === user.id || item.technicianId === user.id || item.userId === user.id;
    return !item.orgId || item.orgId === orgId;
  };

  return {
    personnel,
    organizations,
    devices: db.devices.filter((d) => (isPersonal ? d.ownerUserId === user.id || d.isLocalHost : !d.orgId || d.orgId === orgId)),
    diagnostics: db.diagnostics.filter((d) => (isPersonal ? d.technicianId === user.id : !d.orgId || d.orgId === orgId)),
    alerts: db.alerts.filter((a) => (isPersonal ? a.ownerUserId === user.id : !a.orgId || a.orgId === orgId)),
    tickets: db.tickets.filter((t) => (isPersonal ? t.createdById === user.id : !t.orgId || t.orgId === orgId)),
    notifications: db.notifications.filter(filterByScope),
    companionSessions: db.companionSessions.filter((c) => (isPersonal ? c.createdById === user.id : !c.orgId || c.orgId === orgId))
  };
}

function upsertAlert(db, alertInput, user) {
  const existing = db.alerts.find(
    (a) => a.fingerprint === alertInput.fingerprint && a.status !== 'Resolved' && (a.orgId || null) === (user.orgId || null)
  );
  if (existing) {
    existing.lastSeenAt = new Date().toISOString();
    existing.occurrences = (existing.occurrences || 1) + 1;
    existing.details = alertInput.details || existing.details;
    existing.severity = alertInput.severity || existing.severity;
    return { alert: existing, created: false };
  }

  const alert = {
    id: uid('alrt'),
    fingerprint: alertInput.fingerprint || uid('fp'),
    deviceId: alertInput.deviceId || 'local-host',
    deviceName: alertInput.deviceName || 'Local Workstation',
    orgId: user.orgId || null,
    ownerUserId: user.id,
    category: alertInput.category || 'System',
    severity: alertInput.severity || 'warning',
    title: alertInput.title,
    details: alertInput.details,
    recommendation: alertInput.recommendation || '',
    status: 'Open',
    occurrences: 1,
    createdAt: new Date().toISOString(),
    lastSeenAt: new Date().toISOString(),
    resolvedBy: null,
    resolvedAt: null
  };
  db.alerts.unshift(alert);

  addNotification(db, {
    title: `${alert.severity.toUpperCase()} Alert: ${alert.title}`,
    message: `${alert.deviceName} — ${alert.details}`,
    severity: alert.severity,
    category: alert.category.toLowerCase(),
    orgId: user.orgId || null,
    userId: user.id,
    targetView: 'dashboard'
  });

  return { alert, created: true };
}

function saveDiagnosticRecord({
  category,
  title,
  deviceId,
  deviceName,
  deviceType,
  healthScore,
  status,
  summary,
  findings,
  recommendations,
  metrics,
  technician,
  alertsToRaise = []
}) {
  const db = readDb();
  const record = {
    id: uid('diag'),
    category,
    title,
    deviceId: deviceId || 'local-host',
    deviceName: deviceName || 'Local Workstation',
    deviceType: deviceType || 'Computer',
    orgId: technician.orgId || null,
    healthScore: typeof healthScore === 'number' ? Math.max(0, Math.min(100, Math.round(healthScore))) : 100,
    status: status || 'Healthy',
    summary,
    findings: findings || [],
    recommendations: recommendations || [],
    metrics: metrics || {},
    technicianId: technician.id,
    technicianName: technician.fullName,
    technicianBadge: technician.badgeId,
    technicianVerifiedIT: Boolean(technician.itVerified),
    createdAt: new Date().toISOString()
  };

  db.diagnostics.unshift(record);
  if (db.diagnostics.length > 300) db.diagnostics = db.diagnostics.slice(0, 300);

  const dev = db.devices.find((d) => d.id === record.deviceId);
  if (dev) {
    dev.lastHealthScore = record.healthScore;
    dev.status = record.status;
    dev.lastScannedAt = record.createdAt;
    dev.lastScannedBy = technician.fullName;
  }

  const raisedAlerts = [];
  for (const a of alertsToRaise) {
    const res = upsertAlert(db, { ...a, deviceId: record.deviceId, deviceName: record.deviceName }, technician);
    raisedAlerts.push(res.alert);
  }

  addNotification(db, {
    title: `${category} Complete`,
    message: `${record.deviceName}: ${record.status} (${record.healthScore}/100) — ${technician.fullName}`,
    severity: record.status === 'Critical' ? 'critical' : record.status === 'Warning' ? 'warning' : 'success',
    category: 'diagnostic',
    orgId: technician.orgId || null,
    userId: technician.id,
    targetView: 'reports'
  });

  writeDb(db);
  return { record, raisedAlerts };
}

function upsertDevice(deviceInput, actor) {
  const db = readDb();
  const existing = deviceInput.id ? db.devices.find((d) => d.id === deviceInput.id && (d.orgId || null) === (actor.orgId || null)) : null;
  if (existing) {
    Object.assign(existing, {
      name: deviceInput.name ?? existing.name,
      deviceType: deviceInput.deviceType ?? existing.deviceType,
      os: deviceInput.os ?? existing.os,
      location: deviceInput.location ?? existing.location,
      serialOrAssetTag: deviceInput.serialOrAssetTag ?? existing.serialOrAssetTag,
      ipAddress: deviceInput.ipAddress ?? existing.ipAddress,
      updatedAt: new Date().toISOString(),
      updatedBy: actor.fullName
    });
    writeDb(db);
    return existing;
  }

  const device = {
    id: deviceInput.id || uid('dev'),
    name: String(deviceInput.name || '').trim() || 'Unnamed Endpoint',
    deviceType: deviceInput.deviceType || 'Computer',
    os: deviceInput.os || 'Windows 11',
    orgId: actor.orgId || null,
    ownerUserId: actor.id,
    location: deviceInput.location || 'Main Bench',
    serialOrAssetTag: deviceInput.serialOrAssetTag || `AST-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
    ipAddress: deviceInput.ipAddress || '',
    isLocalHost: Boolean(deviceInput.isLocalHost),
    lastHealthScore: typeof deviceInput.lastHealthScore === 'number' ? deviceInput.lastHealthScore : null,
    status: deviceInput.status || 'Pending Scan',
    lastScannedAt: deviceInput.lastScannedAt || null,
    lastScannedBy: deviceInput.lastScannedBy || null,
    enrolledAt: new Date().toISOString(),
    enrolledBy: actor.fullName
  };
  db.devices.unshift(device);
  addNotification(db, {
    title: 'Device Enrolled',
    message: `${device.name} (${device.deviceType}) enrolled by ${actor.fullName}.`,
    severity: 'info',
    category: 'fleet',
    orgId: actor.orgId || null,
    userId: actor.id,
    targetView: 'fleet'
  });
  writeDb(db);
  return device;
}

function createOrganization(orgInput, actor) {
  const db = readDb();
  const name = String(orgInput.name || '').trim();
  if (name.length < 2) throw new Error('Organization name is required.');
  const orgCode = String(orgInput.orgCode || '').trim().toUpperCase() || `ORG-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
  const org = {
    id: uid('org'),
    name,
    sector: orgInput.sector || 'Business',
    orgCode,
    siteCode: orgCode,
    itVerifyKey: `ITK-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
    verifiedDomain: String(orgInput.verifiedDomain || '').trim().toLowerCase().replace(/^@/, ''),
    contactInfo: String(orgInput.contactInfo || '').trim(),
    createdAt: new Date().toISOString(),
    createdBy: actor.fullName
  };
  db.organizations.unshift(org);
  writeDb(db);
  return sanitizeOrg(org, true);
}

function createTicket(ticketInput, actor) {
  const db = readDb();
  const title = String(ticketInput.title || '').trim();
  if (title.length < 3) throw new Error('Ticket title is required.');
  const ticket = {
    id: uid('tkt'),
    title,
    description: String(ticketInput.description || '').trim(),
    deviceId: ticketInput.deviceId || null,
    deviceName: ticketInput.deviceName || 'Workstation / Mobile Bench',
    orgId: actor.orgId || null,
    createdById: actor.id,
    priority: ['Low', 'Medium', 'High', 'Critical'].includes(ticketInput.priority) ? ticketInput.priority : 'Medium',
    status: 'Open',
    assignedToName: ticketInput.assignedToName || (actor.itVerified ? actor.fullName : 'Organization IT Desk'),
    createdBy: actor.fullName,
    createdByRole: actor.role,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };
  db.tickets.unshift(ticket);
  addNotification(db, {
    title: `IT Ticket Opened (${ticket.priority})`,
    message: `${ticket.title} on ${ticket.deviceName} — by ${actor.fullName}`,
    severity: ticket.priority === 'Critical' ? 'critical' : ticket.priority === 'High' ? 'warning' : 'info',
    category: 'ticket',
    orgId: actor.orgId || null,
    userId: actor.id,
    targetView: 'fleet'
  });
  writeDb(db);
  return ticket;
}

function updateTicketStatus(id, status, resolutionNotes, actor) {
  const db = readDb();
  const ticket = db.tickets.find((t) => t.id === id);
  if (!ticket) throw new Error('Ticket not found.');
  if (['Open', 'In Progress', 'Resolved'].includes(status)) ticket.status = status;
  if (resolutionNotes !== undefined) ticket.resolutionNotes = String(resolutionNotes);
  ticket.updatedAt = new Date().toISOString();
  ticket.updatedBy = actor.fullName;
  writeDb(db);
  return ticket;
}

function updateAlertStatus(id, status, actor) {
  const db = readDb();
  const alert = db.alerts.find((a) => a.id === id);
  if (!alert) throw new Error('Alert not found.');
  if (!['Open', 'Acknowledged', 'Resolved'].includes(status)) throw new Error('Invalid alert status.');
  alert.status = status;
  if (status === 'Resolved') {
    alert.resolvedAt = new Date().toISOString();
    alert.resolvedBy = actor.fullName;
  }
  writeDb(db);
  return alert;
}

function markNotificationsRead(ids, actor) {
  const db = readDb();
  const isMatch = (n) => (actor.orgId ? !n.orgId || n.orgId === actor.orgId : n.userId === actor.id || !n.orgId);
  if (ids === 'all') {
    db.notifications.filter(isMatch).forEach((n) => { n.read = true; });
  } else if (Array.isArray(ids)) {
    const set = new Set(ids);
    db.notifications.filter(isMatch).forEach((n) => { if (set.has(n.id)) n.read = true; });
  }
  writeDb(db);
  return db.notifications.filter(isMatch);
}

// Companion Bridge Sessions for Dead / Switched-Off Devices (Laptops, Computers & Phones)
function createCompanionSession({ targetModel, deviceCategory, platform, serialOrImei, symptomSummary }, actor) {
  const db = readDb();
  const code = `LINK-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
  const inferredCat = deviceCategory || (/mac|laptop|book|thinkpad|dell|hp|lenovo|asus|acer|msi/i.test(`${platform} ${targetModel}`) ? 'Laptop' : /desktop|pc|workstation/i.test(`${platform} ${targetModel}`) ? 'Computer' : 'Phone');
  const session = {
    id: uid('comp'),
    code,
    deviceCategory: inferredCat,
    targetModel: String(targetModel || `Faulty ${inferredCat}`).trim(),
    platform: platform || (inferredCat === 'Laptop' ? 'Windows Laptop' : 'Android'),
    serialOrImei: String(serialOrImei || '').trim(),
    symptomSummary: String(symptomSummary || 'Device is off / black screen / unresponsive').trim(),
    orgId: actor.orgId || null,
    createdById: actor.id,
    createdBy: actor.fullName,
    status: 'Awaiting Companion Data',
    entries: [],
    createdAt: new Date().toISOString()
  };
  db.companionSessions.unshift(session);
  if (db.companionSessions.length > 100) db.companionSessions = db.companionSessions.slice(0, 100);
  writeDb(db);
  return session;
}

function getCompanionByCode(code) {
  const db = readDb();
  return db.companionSessions.find((c) => c.code.toUpperCase() === String(code || '').trim().toUpperCase()) || null;
}

function submitCompanionEntry(code, entryInput) {
  const db = readDb();
  const session = db.companionSessions.find((c) => c.code.toUpperCase() === String(code || '').trim().toUpperCase());
  if (!session) throw new Error('Companion Link Code not found.');

  const entry = {
    id: uid('cent'),
    submittedFrom: String(entryInput.submittedFrom || 'Secondary Companion Device').trim(),
    usbVoltageV: entryInput.usbVoltageV !== undefined && entryInput.usbVoltageV !== '' ? Number(entryInput.usbVoltageV) : null,
    usbCurrentA: entryInput.usbCurrentA !== undefined && entryInput.usbCurrentA !== '' ? Number(entryInput.usbCurrentA) : null,
    usbDetectedMode: String(entryInput.usbDetectedMode || '').trim(),
    ledOrBeepCode: String(entryInput.ledOrBeepCode || '').trim(),
    externalMonitorState: String(entryInput.externalMonitorState || '').trim(),
    crashOrPanicText: String(entryInput.crashOrPanicText || '').trim().slice(0, 12000),
    cloudFindMyState: String(entryInput.cloudFindMyState || '').trim(),
    notes: String(entryInput.notes || '').trim(),
    submittedAt: new Date().toISOString()
  };
  session.entries.unshift(entry);
  session.status = 'Companion Data Received';

  addNotification(db, {
    title: `Companion Data Received (${session.code})`,
    message: `${session.targetModel} updated from ${entry.submittedFrom}.`,
    severity: 'info',
    category: 'hardware',
    orgId: session.orgId,
    userId: session.createdById,
    targetView: 'companion'
  });

  writeDb(db);
  return { session, entry };
}

module.exports = {
  readDb,
  writeDb,
  getAuthStatus,
  registerAccount,
  loginAccount,
  getSessionUser,
  logoutSession,
  verifyPersonnelAccess,
  updatePersonnelStatus,
  lookupVerification,
  listScopedState,
  saveDiagnosticRecord,
  upsertDevice,
  createOrganization,
  createTicket,
  updateTicketStatus,
  updateAlertStatus,
  markNotificationsRead,
  addNotification,
  createCompanionSession,
  getCompanionByCode,
  submitCompanionEntry
};
