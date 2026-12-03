const os = require('os');
const fs = require('fs');
const path = require('path');
const dns = require('dns');
const net = require('net');
const tls = require('tls');
const crypto = require('crypto');
const { execFile } = require('child_process');

let prevCpuSnapshot = os.cpus();

function computeCpuLoad() {
  const current = os.cpus();
  let idleDiff = 0;
  let totalDiff = 0;
  for (let i = 0; i < current.length; i++) {
    const prev = prevCpuSnapshot[i] ? prevCpuSnapshot[i].times : current[i].times;
    const cur = current[i].times;
    const prevTotal = prev.user + prev.nice + prev.sys + prev.idle + prev.irq;
    const curTotal = cur.user + cur.nice + cur.sys + cur.idle + cur.irq;
    idleDiff += Math.max(0, cur.idle - prev.idle);
    totalDiff += Math.max(0, curTotal - prevTotal);
  }
  prevCpuSnapshot = current;
  if (totalDiff === 0) return 0;
  return Math.round(((totalDiff - idleDiff) / totalDiff) * 100);
}

function runPs(script, timeoutMs = 18000) {
  return new Promise((resolve) => {
    if (process.platform !== 'win32') {
      return resolve({ ok: false, error: 'Non-Windows host', data: null, raw: '' });
    }
    const encoded = Buffer.from(script, 'utf16le').toString('base64');
    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded],
      { timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 },
      (err, stdout, stderr) => {
        const raw = (stdout || '').trim();
        if (err && !raw) {
          return resolve({ ok: false, error: stderr || err.message, data: null, raw: '' });
        }
        if (!raw) return resolve({ ok: true, data: null, raw: '' });
        try {
          resolve({ ok: true, data: JSON.parse(raw), raw });
        } catch {
          resolve({ ok: true, data: raw, raw });
        }
      }
    );
  });
}

function runCmd(cmd, args, timeoutMs = 12000) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: timeoutMs, maxBuffer: 2 * 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({
        ok: !err,
        code: err ? err.code : 0,
        stdout: (stdout || '').trim(),
        stderr: (stderr || '').trim()
      });
    });
  });
}

function asArray(val) {
  if (!val) return [];
  return Array.isArray(val) ? val : [val];
}

function getLiveTelemetry() {
  const cpus = os.cpus();
  const cpuLoad = computeCpuLoad();
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const usedMem = totalMem - freeMem;
  const memPct = Math.round((usedMem / totalMem) * 100);

  const nets = [];
  const ifaces = os.networkInterfaces();
  for (const [name, addrs] of Object.entries(ifaces)) {
    for (const addr of addrs || []) {
      if (addr.family === 'IPv4' && !addr.internal) {
        nets.push({ name, address: addr.address, mac: addr.mac, netmask: addr.netmask });
      }
    }
  }

  return {
    timestamp: new Date().toISOString(),
    hostname: os.hostname(),
    platform: os.platform(),
    release: os.release(),
    arch: os.arch(),
    uptimeSeconds: Math.floor(os.uptime()),
    cpuModel: cpus[0] ? cpus[0].model.trim() : 'Unknown CPU',
    cpuCores: cpus.length,
    cpuLoadPct: cpuLoad,
    totalMemGB: Number((totalMem / 1024 ** 3).toFixed(2)),
    usedMemGB: Number((usedMem / 1024 ** 3).toFixed(2)),
    freeMemGB: Number((freeMem / 1024 ** 3).toFixed(2)),
    memPct,
    interfaces: nets
  };
}

const PNP_ERROR_MAP = {
  1: 'Device is not configured correctly (Code 1) — reinstall or update driver.',
  10: 'Device cannot start (Code 10) — driver failure or hardware fault.',
  12: 'Cannot find enough free resources (Code 12) — IRQ/PCI conflict.',
  18: 'Reinstall drivers for this device (Code 18).',
  22: 'Device is disabled in Device Manager (Code 22).',
  28: 'Drivers are not installed (Code 28) — missing chipset or vendor driver.',
  31: 'Device is not working properly because Windows cannot load drivers (Code 31).',
  43: 'Windows stopped this device because it reported problems (Code 43) — likely GPU/USB hardware fault.',
  45: 'Currently this hardware device is not connected to the computer (Code 45).',
  52: 'Windows cannot verify the digital signature for the drivers (Code 52).'
};

async function runHardwareProbe() {
  const psScript = `
$ErrorActionPreference = 'SilentlyContinue'
$os = Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, OSArchitecture, BuildNumber, LastBootUpTime
$cpu = Get-CimInstance Win32_Processor | Select-Object Name, MaxClockSpeed, CurrentClockSpeed, NumberOfCores, NumberOfLogicalProcessors, LoadPercentage, Status
$ram = Get-CimInstance Win32_PhysicalMemory | Select-Object BankLabel, Capacity, Speed, Manufacturer, PartNumber
$disks = Get-PhysicalDisk | Select-Object FriendlyName, MediaType, HealthStatus, OperationalStatus, Size
$vols = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID, VolumeName, Size, FreeSpace, FileSystem
$gpu = Get-CimInstance Win32_VideoController | Select-Object Name, DriverVersion, DriverDate, VideoProcessor, AdapterRAM, Status, ConfigManagerErrorCode, PNPDeviceID
$bat = Get-CimInstance Win32_Battery | Select-Object Name, EstimatedChargeRemaining, BatteryStatus, Status
$fans = Get-CimInstance Win32_Fan | Select-Object Name, Status, DesiredSpeed, ActiveCooling
$tempProbes = Get-CimInstance Win32_TemperatureProbe | Select-Object Name, CurrentReading, Status
$acpiTemps = Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature | Select-Object InstanceName, CurrentTemperature
$netAdapters = Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed, MacAddress, DriverVersion, MediaConnectionState
$netStats = Get-NetAdapterStatistics | Select-Object Name, ReceivedDiscardedPackets, ReceivedPacketErrors, OutboundDiscardedPackets, OutboundPacketErrors
$pnpErr = Get-CimInstance Win32_PnPEntity | Where-Object { $_.ConfigManagerErrorCode -ne 0 } | Select-Object -First 20 Name, PNPClass, ConfigManagerErrorCode, DeviceID
$sysEvents = Get-WinEvent -FilterHashtable @{LogName='System'; Level=1,2,3} -MaxEvents 20 | Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message
[PSCustomObject]@{
  os = $os
  cpu = @($cpu)
  ram = @($ram)
  disks = @($disks)
  volumes = @($vols)
  gpu = @($gpu)
  battery = @($bat)
  fans = @($fans)
  tempProbes = @($tempProbes)
  acpiTemps = @($acpiTemps)
  netAdapters = @($netAdapters)
  netStats = @($netStats)
  pnpErrors = @($pnpErr)
  systemErrors = @($sysEvents)
} | ConvertTo-Json -Depth 4
`;

  const res = await runPs(psScript, 20000);
  const telemetry = getLiveTelemetry();
  const findings = [];
  const recommendations = [];
  const alertsToRaise = [];
  let score = 100;

  if (!res.ok || !res.data) {
    return {
      healthScore: 80,
      status: 'Warning',
      summary: 'Partial hardware telemetry collected from Node OS API (CIM query unavailable).',
      findings: [
        {
          component: 'Hardware Telemetry',
          severity: 'warning',
          status: 'Limited',
          detail: res.error || 'Windows CIM probe did not return full device tables.'
        }
      ],
      recommendations: ['Run TechPulse with standard local privileges to inspect Device Manager, GPU, Cooling, NICs & SMART health.'],
      metrics: { telemetry },
      alertsToRaise: []
    };
  }

  const d = res.data;
  const disks = asArray(d.disks);
  const volumes = asArray(d.volumes);
  const pnpErrors = asArray(d.pnpErrors);
  const batteries = asArray(d.battery);
  const gpus = asArray(d.gpu);
  const cpus = asArray(d.cpu);
  const ramModules = asArray(d.ram);
  const fans = asArray(d.fans);
  const acpiTemps = asArray(d.acpiTemps);
  const netAdapters = asArray(d.netAdapters);
  const netStats = asArray(d.netStats);
  const sysErrors = asArray(d.systemErrors);

  // 1. Storage SMART & Volume Capacity
  for (const disk of disks) {
    const unhealthy = disk.HealthStatus && disk.HealthStatus !== 'Healthy';
    if (unhealthy) {
      score -= 30;
      const detail = `${disk.FriendlyName} reports HealthStatus="${disk.HealthStatus}" (${disk.OperationalStatus || 'Degraded'}).`;
      findings.push({ component: `Disk: ${disk.FriendlyName}`, severity: 'critical', status: 'Fault Detected', detail });
      recommendations.push(`Back up data immediately from "${disk.FriendlyName}" and replace the drive.`);
      alertsToRaise.push({
        fingerprint: `hw-disk-${disk.FriendlyName}`,
        category: 'Hardware',
        severity: 'critical',
        title: `Storage Drive Health Warning (${disk.FriendlyName})`,
        details: detail,
        recommendation: 'Back up drive immediately and schedule SSD/HDD replacement.'
      });
    } else {
      findings.push({
        component: `Disk: ${disk.FriendlyName}`,
        severity: 'ok',
        status: 'Healthy',
        detail: `${disk.MediaType || 'Drive'} · ${disk.Size ? (disk.Size / 1e9).toFixed(0) + ' GB' : ''} · Operational: ${disk.OperationalStatus || 'OK'}`
      });
    }
  }

  for (const v of volumes) {
    if (!v.Size) continue;
    const pctFree = Math.round((v.FreeSpace / v.Size) * 100);
    const freeGB = (v.FreeSpace / 1e9).toFixed(1);
    const totalGB = (v.Size / 1e9).toFixed(1);
    if (pctFree <= 8) {
      score -= 18;
      const detail = `Drive ${v.DeviceID} critically low: ${freeGB} GB free of ${totalGB} GB (${pctFree}% free).`;
      findings.push({ component: `Volume ${v.DeviceID}`, severity: 'critical', status: 'Critical Space', detail });
      recommendations.push(`Free up space on ${v.DeviceID} — low disk space causes OS freezes and installer failures.`);
      alertsToRaise.push({
        fingerprint: `hw-space-${v.DeviceID}`,
        category: 'Maintenance',
        severity: 'critical',
        title: `Low Disk Space on ${v.DeviceID}`,
        details: detail,
        recommendation: 'Clear Temp/WinSxS/Downloads to maintain >=15% free space.'
      });
    } else if (pctFree <= 15) {
      score -= 8;
      findings.push({ component: `Volume ${v.DeviceID}`, severity: 'warning', status: 'Low Space', detail: `${freeGB} GB free of ${totalGB} GB (${pctFree}% free).` });
    } else {
      findings.push({ component: `Volume ${v.DeviceID}`, severity: 'ok', status: 'Healthy', detail: `${freeGB} GB free of ${totalGB} GB (${pctFree}% free, ${v.FileSystem || 'NTFS'}).` });
    }
  }

  // 2. GPU Subsystem Diagnostics
  const gpuTdrEvents = sysErrors.filter((e) => /nvlddmkm|amdkmdag|igfx|display/i.test(`${e.ProviderName || ''} ${e.Message || ''}`) || Number(e.Id) === 4101);
  for (const g of gpus) {
    const errCode = Number(g.ConfigManagerErrorCode || 0);
    const vramGB = g.AdapterRAM ? `${(Number(g.AdapterRAM) / 1024 ** 3).toFixed(1)} GB VRAM` : 'Shared/Integrated VRAM';
    const gpuOk = (!g.Status || g.Status === 'OK') && errCode === 0;
    if (!gpuOk) {
      score -= 20;
      const detail = `${g.Status || 'Fault'} (PnP Code ${errCode}) · Driver v${g.DriverVersion || 'Unknown'} · ${vramGB}`;
      findings.push({ component: `GPU: ${g.Name}`, severity: 'critical', status: `Fault Code ${errCode}`, detail });
      recommendations.push(`Clean-reinstall GPU driver for "${g.Name}" using DDU or inspect PCIe/thermal paste.`);
      alertsToRaise.push({
        fingerprint: `hw-gpu-${g.Name}-${errCode}`,
        category: 'Hardware',
        severity: 'critical',
        title: `GPU Fault Detected (${g.Name})`,
        details: detail,
        recommendation: 'Reinstall OEM display driver or test hardware under load.'
      });
    } else {
      findings.push({
        component: `GPU: ${g.Name}`,
        severity: gpuTdrEvents.length > 0 ? 'warning' : 'ok',
        status: gpuTdrEvents.length > 0 ? `${gpuTdrEvents.length} TDR Reset(s)` : 'Healthy',
        detail: `${g.VideoProcessor || 'Graphics Processor'} · ${vramGB} · Driver v${g.DriverVersion || 'Unknown'}`
      });
    }
  }
  if (gpuTdrEvents.length > 0) {
    score -= 10;
    recommendations.push(`Detected ${gpuTdrEvents.length} GPU driver timeout/TDR event(s) (Event 4101) — check GPU temps, PSU rails, and update display drivers.`);
  }

  // 3. Cooling Systems & Thermal Throttling Diagnostics
  const parsedTempsC = acpiTemps
    .filter((t) => typeof t.CurrentTemperature === 'number' && t.CurrentTemperature > 2000)
    .map((t) => ({ name: t.InstanceName || 'Thermal Zone', celsius: Number(((t.CurrentTemperature - 2732) / 10).toFixed(1)) }));
  const maxTempC = parsedTempsC.length > 0 ? Math.max(...parsedTempsC.map((t) => t.celsius)) : null;

  const primaryCpu = cpus[0];
  const cpuClockRatio = primaryCpu && primaryCpu.MaxClockSpeed
    ? Math.round((primaryCpu.CurrentClockSpeed / primaryCpu.MaxClockSpeed) * 100)
    : null;
  const thermalEvents = sysErrors.filter((e) => /thermal|acpi|kernel-power/i.test(`${e.ProviderName || ''} ${e.Message || ''}`) && Number(e.Id) === 41);

  if (maxTempC !== null) {
    const tempSev = maxTempC >= 90 ? 'critical' : maxTempC >= 78 ? 'warning' : 'ok';
    if (tempSev === 'critical') score -= 20;
    else if (tempSev === 'warning') score -= 8;
    findings.push({
      component: 'Cooling & Thermal Sensors',
      severity: tempSev,
      status: `${maxTempC}°C Peak`,
      detail: `ACPI Zones: ${parsedTempsC.map((t) => `${t.celsius}°C`).join(', ')} · Fan objects: ${fans.length}`
    });
    if (tempSev !== 'ok') {
      recommendations.push(`High thermal reading (${maxTempC}°C) — clean heatsink dust, verify fan spin, and replace dried thermal paste.`);
      alertsToRaise.push({
        fingerprint: `hw-thermal-${Math.floor(maxTempC / 5)}`,
        category: 'Hardware',
        severity: tempSev,
        title: `Elevated System Temperature (${maxTempC}°C)`,
        details: `Cooling system thermal zone reached ${maxTempC}°C.`,
        recommendation: 'Inspect cooling fans, vents, and thermal compound.'
      });
    }
  } else {
    const throttled = cpuClockRatio !== null && cpuClockRatio < 45 && telemetry.cpuLoadPct > 40;
    if (throttled) score -= 12;
    findings.push({
      component: 'Cooling & Thermal Management',
      severity: throttled ? 'warning' : thermalEvents.length > 0 ? 'warning' : 'ok',
      status: throttled ? 'Possible Throttling' : fans.length > 0 ? `${fans.length} Fan(s) OK` : 'Firmware Managed',
      detail: `CPU clock: ${primaryCpu ? `${primaryCpu.CurrentClockSpeed}/${primaryCpu.MaxClockSpeed} MHz (${cpuClockRatio}%)` : 'N/A'} · ACPI raw sensors locked by OEM BIOS · Thermal/Power events: ${thermalEvents.length}`
    });
    if (throttled) {
      recommendations.push('CPU clock speed dropped below 45% under load — inspect laptop fan airflow and cooling paste for thermal throttling.');
    }
  }

  // 4. Network Adapters Hardware & Packet Error Diagnostics
  const statMap = new Map(netStats.map((s) => [s.Name, s]));
  for (const nic of netAdapters) {
    const st = statMap.get(nic.Name) || {};
    const pktErrors = Number(st.ReceivedPacketErrors || 0) + Number(st.OutboundPacketErrors || 0);
    const pktDrops = Number(st.ReceivedDiscardedPackets || 0) + Number(st.OutboundDiscardedPackets || 0);
    const isUp = String(nic.Status).toLowerCase() === 'up';
    const nicSev = pktErrors > 25 ? 'warning' : isUp ? 'ok' : 'info';
    if (pktErrors > 25) {
      score -= 8;
      recommendations.push(`Network adapter "${nic.Name}" logged ${pktErrors} packet error(s) — check Ethernet cable, Wi-Fi driver, or hardware NIC.`);
    }
    findings.push({
      component: `Network Adapter: ${nic.Name}`,
      severity: nicSev,
      status: isUp ? `Up · ${nic.LinkSpeed || 'Active'}` : nic.Status || 'Disconnected',
      detail: `${nic.InterfaceDescription} · Driver v${nic.DriverVersion || '?'} · Errors: ${pktErrors} · Drops: ${pktDrops}`
    });
  }

  // 5. PnP Device Manager Errors
  if (pnpErrors.length > 0) {
    score -= Math.min(35, pnpErrors.length * 10);
    for (const dev of pnpErrors) {
      const code = dev.ConfigManagerErrorCode;
      const hint = PNP_ERROR_MAP[code] || `Device Manager Error Code ${code}.`;
      findings.push({
        component: dev.Name || 'Unknown Hardware Device',
        severity: code === 43 || code === 10 ? 'critical' : 'warning',
        status: `Error Code ${code}`,
        detail: `${dev.PNPClass || 'Hardware'}: ${hint}`
      });
      alertsToRaise.push({
        fingerprint: `hw-pnp-${dev.DeviceID || dev.Name}-${code}`,
        category: 'Hardware',
        severity: code === 43 || code === 10 ? 'critical' : 'warning',
        title: `Hardware/Driver Fault: ${dev.Name || 'PnP Device'}`,
        details: hint,
        recommendation: 'Inspect Device Manager, reseat component, or reinstall signed OEM driver.'
      });
    }
    recommendations.push(`Repair ${pnpErrors.length} Device Manager component(s) reporting non-zero error codes.`);
  } else {
    findings.push({
      component: 'PnP Hardware Bus',
      severity: 'ok',
      status: 'No Faults',
      detail: 'All enumerated motherboard, USB, audio, and PCIe devices report ErrorCode = 0.'
    });
  }

  // 6. Memory & Battery
  findings.push({
    component: 'System Memory (RAM)',
    severity: telemetry.memPct >= 92 ? 'warning' : 'ok',
    status: telemetry.memPct >= 92 ? 'High Pressure' : 'Healthy',
    detail: `${telemetry.usedMemGB} GB / ${telemetry.totalMemGB} GB used (${telemetry.memPct}%) across ${ramModules.length || 1} DIMM(s).`
  });
  for (const bat of batteries) {
    findings.push({
      component: `Battery (${bat.Name || 'Internal'})`,
      severity: bat.Status === 'OK' ? 'ok' : 'warning',
      status: bat.Status || 'Detected',
      detail: `Charge: ${bat.EstimatedChargeRemaining ?? 'N/A'}%`
    });
  }

  if (recommendations.length === 0) {
    recommendations.push('CPU, GPU, cooling, storage, memory, and network adapters are operating cleanly.');
  }

  score = Math.max(5, Math.min(100, score));
  const status = score >= 85 ? 'Healthy' : score >= 60 ? 'Warning' : 'Critical';

  return {
    healthScore: score,
    status,
    summary: `Probed ${disks.length} disk(s), ${gpus.length} GPU(s), ${netAdapters.length} network adapter(s), cooling/thermals, and PnP bus (${pnpErrors.length} fault(s)).`,
    findings,
    recommendations,
    alertsToRaise,
    metrics: {
      os: d.os,
      cpus,
      ramModules,
      disks,
      volumes,
      gpus,
      fans,
      acpiTemps: parsedTempsC,
      netAdapters,
      netStats,
      batteries,
      pnpErrors,
      recentSystemErrors: sysErrors.slice(0, 8),
      telemetry
    }
  };
}

// Network-Caused Lag vs Local Hardware Bottleneck Detector
async function runLagCauseProbe({ targetHost = '1.1.1.1' } = {}) {
  const cleanTarget = String(targetHost || '1.1.1.1').trim().replace(/^https?:\/\//i, '').split('/')[0].split(':')[0];
  if (!/^[a-zA-Z0-9.-]{1,253}$/.test(cleanTarget)) {
    throw new Error('Invalid target host.');
  }

  const psScript = `
$ErrorActionPreference = 'SilentlyContinue'
$gw = (Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null } | Select-Object -First 1).IPv4DefaultGateway.NextHop
$diskPerf = Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk | Where-Object { $_.Name -eq '_Total' } | Select-Object PercentDiskTime, CurrentDiskQueueLength
$topProcs = Get-Process | Sort-Object CPU -Descending | Select-Object -First 5 ProcessName, Id, @{n='MemMB';e={[math]::Round($_.WorkingSet64/1MB,1)}}
$netStats = Get-NetAdapterStatistics | Select-Object Name, ReceivedDiscardedPackets, ReceivedPacketErrors, OutboundDiscardedPackets, OutboundPacketErrors
$wlan = netsh wlan show interfaces 2>$null | Out-String
[PSCustomObject]@{
  gateway = $gw
  diskPerf = $diskPerf
  topProcs = @($topProcs)
  netStats = @($netStats)
  wlanRaw = $wlan
} | ConvertTo-Json -Depth 4
`;

  const [psRes, extPing] = await Promise.all([
    runPs(psScript, 12000),
    runCmd('ping', process.platform === 'win32' ? ['-n', '5', '-w', '1500', cleanTarget] : ['-c', '5', cleanTarget], 12000)
  ]);

  const telemetry = getLiveTelemetry();
  const data = psRes.ok && psRes.data ? psRes.data : {};
  const gwIp = data.gateway || null;
  let gwPing = null;
  if (gwIp) {
    gwPing = await runCmd('ping', process.platform === 'win32' ? ['-n', '5', '-w', '1000', gwIp] : ['-c', '5', gwIp], 8000);
  }

  const parsePing = (stdout = '') => {
    const times = [...stdout.matchAll(/time[=<]\s*(\d+(?:\.\d+)?)\s*ms/gi)].map((m) => Number(m[1]));
    const lossMatch = stdout.match(/(\d+)%\s*(?:packet\s+)?loss/i);
    const packetLossPct = lossMatch ? Number(lossMatch[1]) : (times.length === 0 ? 100 : 0);
    const avgMs = times.length ? Math.round(times.reduce((a, b) => a + b, 0) / times.length) : null;
    const minMs = times.length ? Math.min(...times) : null;
    const maxMs = times.length ? Math.max(...times) : null;
    const jitterMs = times.length > 1 ? Math.round(maxMs - minMs) : 0;
    return { packetLossPct, avgMs, minMs, maxMs, jitterMs };
  };

  const extStats = parsePing(extPing.stdout);
  const gwStats = gwPing ? parsePing(gwPing.stdout) : null;

  const wlanText = String(data.wlanRaw || '');
  const sigMatch = wlanText.match(/Signal\s*:\s*(\d+)%/i);
  const wifiSignalPct = sigMatch ? Number(sigMatch[1]) : null;

  const diskPct = data.diskPerf ? Number(data.diskPerf.PercentDiskTime || 0) : 0;
  const diskQueue = data.diskPerf ? Number(data.diskPerf.CurrentDiskQueueLength || 0) : 0;
  const totalNicErrors = asArray(data.netStats).reduce(
    (sum, s) => sum + Number(s.ReceivedPacketErrors || 0) + Number(s.OutboundPacketErrors || 0),
    0
  );

  // Score Network Lag Factors vs Local Hardware Bottleneck Factors
  let netLagScore = 0;
  let hwLagScore = 0;
  const findings = [];
  const recommendations = [];
  const alertsToRaise = [];

  if (extStats.packetLossPct >= 20 || (gwStats && gwStats.packetLossPct >= 10)) {
    netLagScore += 50;
    findings.push({
      component: 'Network Packet Loss',
      severity: 'critical',
      status: `Ext ${extStats.packetLossPct}% · GW ${gwStats ? gwStats.packetLossPct : 'N/A'}%`,
      detail: 'Dropped packets force TCP retransmissions and stall cloud apps, remote desktops, and browsers.'
    });
    recommendations.push('High packet loss detected — test via wired Ethernet to isolate faulty Wi-Fi card/AP vs ISP router.');
  } else if (extStats.jitterMs >= 60 || (extStats.avgMs !== null && extStats.avgMs >= 140)) {
    netLagScore += 35;
    findings.push({
      component: 'Network Latency & Jitter',
      severity: 'warning',
      status: `${extStats.avgMs}ms avg · ${extStats.jitterMs}ms jitter`,
      detail: 'Unstable latency spikes cause video calls, file shares, and web UIs to stutter or freeze.'
    });
    recommendations.push('High network jitter — check for background cloud sync, weak Wi-Fi, or bufferbloat on router.');
  } else {
    findings.push({
      component: 'Network Latency & Loss',
      severity: 'ok',
      status: `${extStats.avgMs ?? '--'}ms · ${extStats.packetLossPct}% loss`,
      detail: `Jitter: ${extStats.jitterMs}ms${gwStats ? ` · Gateway (${gwIp}): ${gwStats.avgMs ?? '--'}ms` : ''}`
    });
  }

  if (wifiSignalPct !== null) {
    if (wifiSignalPct < 50) netLagScore += 25;
    findings.push({
      component: 'Wi-Fi Signal Strength',
      severity: wifiSignalPct < 50 ? 'warning' : 'ok',
      status: `${wifiSignalPct}% Signal`,
      detail: wifiSignalPct < 50 ? 'Weak Wi-Fi signal causes frequent rate drops and micro-freezes.' : 'Strong Wi-Fi link.'
    });
  }

  if (totalNicErrors > 25) {
    netLagScore += 20;
    findings.push({
      component: 'NIC Hardware Packet Errors',
      severity: 'warning',
      status: `${totalNicErrors} Errors`,
      detail: 'Adapter-level RX/TX errors indicate bad patch cable, EMI interference, or failing NIC.'
    });
  }

  // Local Hardware Bottleneck Checks
  if (telemetry.cpuLoadPct >= 88) {
    hwLagScore += 40;
    findings.push({ component: 'CPU Saturation', severity: 'critical', status: `${telemetry.cpuLoadPct}% Load`, detail: 'CPU is saturated locally — local tasks will freeze regardless of internet speed.' });
    recommendations.push('Close high-CPU processes or check for thermal throttling.');
  } else {
    findings.push({ component: 'CPU Load', severity: 'ok', status: `${telemetry.cpuLoadPct}%`, detail: 'CPU has ample headroom.' });
  }

  if (telemetry.memPct >= 90) {
    hwLagScore += 35;
    findings.push({ component: 'RAM Memory Exhaustion', severity: 'critical', status: `${telemetry.memPct}% Used`, detail: 'System is paging to disk, causing severe UI freezes.' });
    recommendations.push('Free RAM or upgrade memory capacity.');
  } else {
    findings.push({ component: 'RAM Pressure', severity: 'ok', status: `${telemetry.memPct}% Used`, detail: `${telemetry.freeMemGB} GB free.` });
  }

  if (diskPct >= 85 || diskQueue >= 3) {
    hwLagScore += 40;
    findings.push({ component: 'Storage I/O Saturation', severity: 'critical', status: `${diskPct}% Active (Q=${diskQueue})`, detail: 'High disk queue causes Windows apps and Explorer to freeze.' });
    recommendations.push('Inspect disk health or upgrade HDD to NVMe/SATA SSD.');
  } else {
    findings.push({ component: 'Storage I/O Load', severity: 'ok', status: `${diskPct}% Active`, detail: `Disk queue length: ${diskQueue}` });
  }

  let verdict = 'System Responsive — No Severe Network or Hardware Lag Detected';
  if (netLagScore >= 35 && hwLagScore >= 35) {
    verdict = 'Combined Lag: Both Network Instability AND Local Hardware Saturation Detected';
  } else if (netLagScore >= 35) {
    verdict = 'YES — Network Instability Is Causing Lag / Freezes (Local CPU/RAM/Disk Are Healthy)';
    alertsToRaise.push({
      fingerprint: `net-lag-${cleanTarget}`,
      category: 'Network',
      severity: netLagScore >= 50 ? 'critical' : 'warning',
      title: 'Network-Caused System Lag Detected',
      details: `${verdict} (Loss: ${extStats.packetLossPct}%, Jitter: ${extStats.jitterMs}ms)`,
      recommendation: 'Switch to wired Ethernet, inspect router/DNS, or replace failing network adapter.'
    });
  } else if (hwLagScore >= 35) {
    verdict = 'NO — Lag Is Caused by Local Hardware Bottleneck (CPU/RAM/Disk), NOT the Network';
  }

  const healthScore = Math.max(10, 100 - Math.max(netLagScore, hwLagScore));
  return {
    healthScore,
    status: healthScore >= 85 ? 'Healthy' : healthScore >= 60 ? 'Warning' : 'Critical',
    verdict,
    summary: verdict,
    findings,
    recommendations: recommendations.length ? recommendations : ['Network and local compute metrics look smooth.'],
    alertsToRaise,
    metrics: {
      verdict,
      netLagScore,
      hwLagScore,
      extStats,
      gwIp,
      gwStats,
      wifiSignalPct,
      diskPct,
      diskQueue,
      topProcs: asArray(data.topProcs),
      telemetry
    }
  };
}

// Probe real USB-connected faulty devices: phones (DFU/Recovery/EDL/Preloader/ADB) & dead laptop SSD/NVMe USB docks
async function probeUsbConnectedDevices() {
  const psScript = `
$ErrorActionPreference = 'SilentlyContinue'
$usb = Get-CimInstance Win32_PnPEntity | Where-Object {
  $_.DeviceID -match 'VID_05AC|VID_04E8|VID_18D1|VID_05C6|VID_0E8D|VID_2717|VID_12D1|VID_22B8|VID_0FCE|VID_2A70|VID_174C|VID_152D|VID_0BDA' -or
  $_.Name -match 'ADB|Fastboot|Android|iPhone|iPad|Apple Mobile|Recovery|DFU|QDLoader|9008|Preloader|MediaTek|Samsung|MTP|UAS|NVMe|SATA Bridge|ASMedia|JMicron'
} | Select-Object Name, Status, ConfigManagerErrorCode, PNPClass, DeviceID
$extDisks = Get-Disk | Where-Object { $_.BusType -eq 'USB' } | Select-Object Number, FriendlyName, OperationalStatus, HealthStatus, Size
[PSCustomObject]@{ usb = @($usb); extDisks = @($extDisks) } | ConvertTo-Json -Depth 3
`;
  const [usbRes, adbRes, fbRes] = await Promise.all([
    runPs(psScript, 10000),
    runCmd('adb', ['devices', '-l'], 4000),
    runCmd('fastboot', ['devices'], 4000)
  ]);

  const rawUsb = usbRes.ok && usbRes.data ? asArray(usbRes.data.usb) : [];
  const extDisks = usbRes.ok && usbRes.data ? asArray(usbRes.data.extDisks) : [];

  const usbDevices = rawUsb.map((d) => {
    const id = String(d.DeviceID || '').toUpperCase();
    const nm = String(d.Name || '');
    let interpretation = 'USB diagnostic / bridge device enumerated on host bus.';
    if (/VID_05AC.*PID_1227|DFU/i.test(id + nm)) {
      interpretation = 'Apple DFU Mode (iPhone/iPad/Mac T2/Apple Silicon) detected! USB/PMIC rails are alive, OS/BridgeOS/NAND boot failed.';
    } else if (/VID_05AC.*PID_1281|RECOVERY/i.test(id + nm)) {
      interpretation = 'Apple Recovery Mode detected — OS boot failed or update interrupted (check Error 4013/9/14).';
    } else if (/9008|QDLOADER|VID_05C6/i.test(id + nm)) {
      interpretation = 'Qualcomm EDL (9008) emergency mode — SoC alive, eMMC/UFS storage or bootloader is corrupted.';
    } else if (/VID_0E8D|PRELOADER|BROM/i.test(id + nm)) {
      interpretation = 'MediaTek Preloader/BROM mode — processor responds over USB even with screen off; firmware/storage fault.';
    } else if (/ADB|ANDROID/i.test(id + nm)) {
      interpretation = 'Android ADB / MTP interface detected — OS is running even if screen stays black (check OLED/backlight)!';
    } else if (/FASTBOOT/i.test(id + nm)) {
      interpretation = 'Android Fastboot Bootloader active — hardware powers on to bootloader; OS partition corrupted.';
    } else if (/UAS|NVME|SATA|ASMEDIA|JMICRON|VID_174C|VID_152D|VID_0BDA/i.test(id + nm)) {
      interpretation = 'External USB SSD/NVMe Bridge Dock detected — ideal for recovering data or scanning a dead laptop drive!';
    }
    return {
      name: d.Name,
      status: d.Status,
      errorCode: d.ConfigManagerErrorCode,
      deviceId: d.DeviceID,
      interpretation
    };
  });

  return {
    probedAt: new Date().toISOString(),
    usbDevices,
    extDisks,
    adbAvailable: adbRes.ok,
    adbOutput: adbRes.ok ? adbRes.stdout : 'adb CLI not installed on this host',
    fastbootAvailable: fbRes.ok,
    fastbootOutput: fbRes.ok ? fbRes.stdout : 'fastboot CLI not installed on this host'
  };
}

function analyzeDeadDeviceEvidence({
  targetModel = 'Faulty Device',
  deviceCategory = 'Phone',
  platform = 'Android',
  usbDetectedMode = '',
  usbVoltageV = null,
  usbCurrentA = null,
  ledOrBeepCode = '',
  externalMonitorState = '',
  crashOrPanicText = '',
  cloudFindMyState = '',
  notes = ''
}) {
  const findings = [];
  const recommendations = [];
  let score = 50;

  const isLaptopOrPc = /laptop|computer|desktop|macbook|windows|linux/i.test(`${deviceCategory} ${platform}`);
  const v = usbVoltageV !== null && usbVoltageV !== '' ? Number(usbVoltageV) : null;
  const a = usbCurrentA !== null && usbCurrentA !== '' ? Number(usbCurrentA) : null;
  const combined = `${usbDetectedMode} ${ledOrBeepCode} ${externalMonitorState} ${crashOrPanicText} ${cloudFindMyState} ${notes}`.toLowerCase();

  // 1. Power / USB-C PD / Amp-Meter Signatures (Laptop & Phone)
  if (v !== null || a !== null) {
    if (isLaptopOrPc) {
      if (v !== null && v <= 6 && (a === null || a <= 0.25)) {
        score = 22;
        findings.push({
          component: 'Laptop USB-C PD Negotiation',
          severity: 'critical',
          status: `${v}V · ${a ?? '?'}A (Stuck at 5V)`,
          detail: 'Laptop charger failed to negotiate 19V–20V USB-C PD — points to faulty USB-C PD controller (CD3215/CD3217/CCG), blown input MOSFET/fuse, or shorted main B+/PPBUS rail.'
        });
        recommendations.push('Disconnect internal battery & CMOS, inspect USB-C port pins, test charger on another laptop, and check main power rail impedance to ground.');
      } else if (a !== null && a <= 0.05) {
        score = 20;
        findings.push({
          component: 'Laptop Primary Power Rail',
          severity: 'critical',
          status: `${v ?? '?'}V · ${a}A (Zero Draw)`,
          detail: '20V/DC present (or 0A draw) with no standby power consumption — missing 3.3V/5V standby LDO, dead EC/SMC chip, or blown DC-in fuse.'
        });
        recommendations.push('Test DC-in jack continuity, reset EC/SMC, and check 3.3V_ALW / 5V_ALW standby coils.');
      } else if (a !== null && a > 0.05 && a <= 0.45) {
        score = 32;
        findings.push({
          component: 'Laptop Pre-POST Power Cycling',
          severity: 'critical',
          status: `${v ?? 20}V · ${a}A (Low / Cycling Draw)`,
          detail: 'Low current draw (0.06A–0.45A) indicates failed POST power sequence: shorted RAM/VCore rail, corrupted BIOS/UEFI SPI flash, or degraded battery pulling rail down.'
        });
        recommendations.push('Unplug internal battery and run on AC charger alone; test with 1 RAM stick removed; re-flash or verify BIOS chip.');
      } else if (a !== null && a >= 1.1) {
        score = 68;
        findings.push({
          component: 'Laptop Active Boot / Charging Draw',
          severity: 'warning',
          status: `${v ?? 20}V · ${a}A (Powering On)`,
          detail: 'Laptop is drawing active power despite black internal display — motherboard is likely alive! Suspect eDP display cable, blown backlight fuse, GPU, or RAM hang.'
        });
        recommendations.push('Plug in an external HDMI/USB-C monitor immediately. If external monitor works, fault is internal LCD/eDP/backlight (not motherboard).');
      }
    } else {
      if (a !== null && a <= 0.03) {
        score = 20;
        findings.push({
          component: 'USB Power Delivery Signature',
          severity: 'critical',
          status: `${v ?? '?'}V · ${a}A (Zero Draw)`,
          detail: 'Phone draws virtually 0.00A — indicates severed charging port/flex, blown fuse, dead PMIC/Tristar/Hydra IC, or short on VBUS.'
        });
        recommendations.push('Clean & inspect charging port pins under microscope; check battery voltage (>3.4V) and check main VCC_MAIN rail for short to ground.');
      } else if (a !== null && a > 0.03 && a <= 0.18) {
        score = 32;
        findings.push({
          component: 'USB Trickle / Stuck Pre-Boot Current',
          severity: 'critical',
          status: `${v ?? 5}V · ${a}A`,
          detail: 'Low stuck draw (0.04A–0.18A) points to deep-discharged battery (<2.9V), faulty charging IC (Tristar/Hydra/BQ), or failed CPU boot handshake.'
        });
        recommendations.push('Boost battery with bench DC supply to 3.8V or test with a known-good battery.');
      } else if (a !== null && a >= 1.1) {
        score = 68;
        findings.push({
          component: 'USB Charging / Boot Power Draw',
          severity: 'warning',
          status: `${v ?? 5}V · ${a}A (Active Draw)`,
          detail: 'Phone is actively drawing boot/charge current despite black screen — strongly suggests dead OLED/LCD panel, loose display FPC, or blown backlight driver!'
        });
        recommendations.push('Test with a known-good screen assembly, check for vibration/ringing or USB enumeration, and inspect backlight filter/diode.');
      } else if (a !== null) {
        findings.push({
          component: 'USB Power Meter Reading',
          severity: 'warning',
          status: `${v ?? '?'}V · ${a}A`,
          detail: 'Moderate current draw recorded; watch whether amperage cycles every 5–15 seconds (indicates bootloop or shorted sensor flex).'
        });
      }
    }
  }

  // 2. Laptop External Monitor Check
  if (/external.*work|hdmi.*ok|external display ok|monitor works/i.test(combined)) {
    score = Math.max(score, 72);
    findings.push({
      component: 'External Display Isolation',
      severity: 'warning',
      status: 'External Video OK',
      detail: 'External HDMI/DP output works while built-in screen stays black — confirms CPU/RAM/Motherboard are healthy; fault is internal LCD panel, eDP cable, or motherboard backlight fuse.'
    });
    recommendations.push('Shine a flashlight closely at the dark screen to check for faint image (blown backlight fuse) vs completely dead panel/eDP cable.');
  } else if (/external.*no|no hdmi|no signal.*fan/i.test(combined)) {
    score = Math.min(score, 35);
    findings.push({
      component: 'No-POST / No External Video',
      severity: 'critical',
      status: 'POST Failure',
      detail: 'Fans/LEDs run with zero video on both internal and external displays — classic RAM seating/failure, corrupted BIOS, or GPU/CPU rail fault.'
    });
    recommendations.push('Reseat or swap RAM modules 1 stick at a time, perform CMOS/EC hard reset (hold power 30s with battery disconnected), and check Caps Lock/LED blink code.');
  }

  // 3. Laptop Beep & LED Blink Codes
  if (ledOrBeepCode || /beep|amber|caps lock|blink|2-1|3-2|1-3-2/.test(combined)) {
    const codeStr = `${ledOrBeepCode} ${notes}`.toLowerCase();
    let decoded = 'Diagnostic blink/beep pattern logged — cross-check OEM service manual.';
    if (/ram|memory|3 beep|2.?3|1.?3.?2|3 long 2 short/.test(codeStr)) {
      decoded = 'RAM / Memory Detection Failure (3 beeps / 2-3 / Caps 3L-2S) — reseat SODIMMs, clean gold contacts, or test single stick.';
    } else if (/bios|2 blink|caps.*2|rom/.test(codeStr)) {
      decoded = 'Corrupted BIOS / UEFI Firmware (2 blinks) — try OEM BIOS Crisis Recovery USB (`Win+B` on HP or `Ctrl+Esc` on Dell).';
    } else if (/cmos|rtc|5 beep|2.?1/.test(codeStr)) {
      decoded = 'CMOS / RTC Battery or CPU Fault (2-1 / 5 beeps) — replace CR2032 CMOS coin cell and clear NVRAM.';
    } else if (/lcd|display|gpu|4 beep|6 beep|8 beep|3.?1/.test(codeStr)) {
      decoded = 'Display / eDP / GPU Hardware Fault — check eDP cable or GPU.';
    }
    findings.push({
      component: 'BIOS Beep / LED Blink Decoder',
      severity: 'critical',
      status: ledOrBeepCode || 'Signal Logged',
      detail: decoded
    });
    recommendations.push(decoded);
  }

  // 4. Emergency USB / DFU / Recovery / EDL Modes
  if (/dfu|recovery|9008|qdloader|preloader|brom|fastboot|odin/.test(combined)) {
    findings.push({
      component: 'Emergency / Bootloader USB Mode',
      severity: 'warning',
      status: 'SoC Alive Over USB',
      detail: isLaptopOrPc
        ? 'Mac/Laptop T2 or Apple Silicon responded in DFU mode over USB-C — try Apple Configurator Revive/Restore from a second Mac.'
        : 'Phone processor & USB data lines responded in low-level recovery/EDL/DFU mode even though normal OS failed to boot.'
    });
    recommendations.push(
      isLaptopOrPc
        ? 'Connect via USB-C DFU port to a second Mac running Apple Configurator and attempt "Revive Device" (preserves data) before Restore.'
        : 'Disconnect earpiece/FaceID/camera flex cables first (a shorted sensor often blocks boot), then try non-destructive firmware recovery.'
    );
  }

  // 5. Crash / Panic Log Keywords
  if (/panic|i2c|nand|smc|aop|userspace watchdog|thermalmonitord|dm-verity|whea|kernel-power/.test(combined)) {
    score = Math.min(score, 30);
    const matched = [];
    if (/i2c|thermalmonitord|aop/.test(combined)) matched.push('I2C / Sensor Flex / Charging Port Thermal Sensor Panic');
    if (/nand|fs_snapshot|apfs|dm-verity/.test(combined)) matched.push('NAND Flash / SSD Storage Partition Corruption');
    if (/userspace watchdog|smc|whea|kernel-power/.test(combined)) matched.push('System Watchdog / SMC / Power Rail Hang');
    findings.push({ component: 'Crash / Panic Log Signature', severity: 'critical', status: 'Log Fault Match', detail: matched.join(' · ') });
    recommendations.push('Isolate disconnected peripheral flexes / SSD / RAM sticks before condemning the mainboard.');
  }

  if (/offline|unreachable|no backup/.test(combined)) {
    findings.push({ component: 'Cloud / Account Telemetry Check', severity: 'info', status: 'Offline', detail: 'Find My / Intune / Cloud device telemetry reports offline — confirms full power/network loss.' });
  }

  if (findings.length === 0) {
    findings.push({
      component: `${targetModel} (${platform}) Companion Intake`,
      severity: 'info',
      status: 'Logged',
      detail: notes || 'Companion record created. Enter USB-C/charger voltage & amps, LED blink/beep codes, or connect its drive/USB port to this PC.'
    });
    recommendations.push(
      isLaptopOrPc
        ? '1) Measure USB-C/charger voltage & amps (5V vs 20V). 2) Perform 30s EC/CMOS power drain with battery unplugged. 3) Pull SSD into a USB dock and run Scan USB.'
        : '1) Connect phone via USB to this PC and run Scan USB. 2) Measure USB voltage & amps. 3) Try forced hardware reboot combo.'
    );
  }

  return {
    healthScore: score,
    status: score >= 75 ? 'Healthy' : score >= 50 ? 'Warning' : 'Critical',
    summary: `Analyzed ${targetModel} (${deviceCategory} · ${platform}) companion telemetry: ${findings.length} diagnostic signal(s).`,
    findings,
    recommendations
  };
}

function analyzeDeviceSymptoms({ deviceCategory = 'Computer', symptoms = [], errorCode = '', notes = '' }) {
  const code = String(errorCode || '').trim().toUpperCase();
  const text = `${code} ${symptoms.join(' ')} ${notes}`.toLowerCase();
  const diagnoses = [];

  const rules = [
    {
      match: () => /whea|0x00000124|machine check|thermal|overheat|shuts down under load|fan loud/.test(text),
      fault: 'CPU / VRM Thermal Throttling or Cooling Failure',
      likelihood: 'High (85%)',
      severity: 'critical',
      checks: [
        'Inspect CPU/GPU heatsink paste and fan spin RPM under load.',
        'Clean dust from radiator fins and check BIOS voltage/fan curves.',
        'Verify PSU voltage stability.'
      ]
    },
    {
      match: () => /memory_management|0x0000001a|irql_not_less|page_fault|3 beeps|ram|no display.*fan spin/.test(text),
      fault: 'Faulty or Unseated RAM Module / Memory Controller',
      likelihood: 'High (82%)',
      severity: 'critical',
      checks: [
        'Power down, remove AC/CMOS, reseat RAM sticks and clean contacts.',
        'Test one RAM stick at a time across DIMM slots.',
        'Run MemTest86 / Windows Memory Diagnostic.'
      ]
    },
    {
      match: () => /inaccessible_boot_device|0x0000007b|smart|clicking|no bootable|ssd not detected/.test(text),
      fault: 'Failing Storage Drive (SSD/NVMe/HDD) or Corrupted Boot Partition',
      likelihood: 'High (88%)',
      severity: 'critical',
      checks: [
        'Check BIOS/UEFI drive detection and AHCI/RAID mode.',
        'Inspect SMART attributes via USB bench dock.',
        'Image/back up drive before running `chkdsk` or `bcdboot`.'
      ]
    },
    {
      match: () => /video_tdr|0x00000116|artifact|flicker|code 43|black screen.*driver/.test(text),
      fault: 'GPU Hardware Failure, VRAM Fault, or Display Driver Crash',
      likelihood: 'High (80%)',
      severity: 'critical',
      checks: [
        'Run DDU in Safe Mode and clean-install OEM GPU driver.',
        'Test external display/cable to isolate panel vs GPU.',
        'Inspect GPU temps and PCIe power connectors.'
      ]
    },
    {
      match: () => deviceCategory === 'Phone' && /boot ?loop|stuck on logo|4013|4014|error 9|panic|nand/.test(text),
      fault: 'Smartphone NAND / Bootloader / Shorted Sensor Flex',
      likelihood: 'High (84%)',
      severity: 'critical',
      checks: [
        'Disconnect earpiece/FaceID/proximity flex — shorted sensors frequently cause iPhone boot loops & Error 4013.',
        'Check USB amp draw and attempt Recovery/DFU diagnostic.',
        'Re-flash firmware non-destructively or check NAND health.'
      ]
    },
    {
      match: () => deviceCategory === 'Phone' && /not charging|slow charge|port|battery drain|swollen|tristar|hydra|pmic/.test(text),
      fault: 'Charging Port Oxidation, Degraded Battery, or Charging IC (PMIC/Hydra)',
      likelihood: 'High (86%)',
      severity: 'warning',
      checks: [
        'Clean & inspect USB-C/Lightning pins under microscope.',
        'Measure draw with USB amp meter (0.00A–0.08A points to charging IC/port).',
        'Replace swollen or <80% capacity battery.'
      ]
    },
    {
      match: () => deviceCategory === 'Phone' && /no service|searching|imei|baseband|sim not/.test(text),
      fault: 'Baseband Modem / RF Fault or Damaged SIM Reader',
      likelihood: 'High (78%)',
      severity: 'warning',
      checks: [
        'Dial *#06# or check Modem Firmware in Settings. Missing firmware = hardware baseband fault.',
        'Test known-good SIM and inspect RF antenna coax cables.'
      ]
    },
    {
      match: () => /liquid|water|spill|corrosion|no power|dead|short/.test(text),
      fault: 'Power Rail Short Circuit / Liquid Corrosion on Logic Board',
      likelihood: 'High (90%)',
      severity: 'critical',
      checks: [
        'Disconnect battery immediately — do NOT repeatedly apply charger.',
        'Inspect board for corrosion, clean with 99% IPA, and check main power rail to ground.'
      ]
    },
    {
      match: () => /touch|digitizer|ghost touch|dead zone/.test(text),
      fault: 'Damaged OLED/LCD Digitizer or Loose Display FPC Connector',
      likelihood: 'High (83%)',
      severity: 'warning',
      checks: [
        'Reseat display FPC connectors with battery disconnected.',
        'Test known-good bench panel before sealing.'
      ]
    }
  ];

  for (const r of rules) {
    if (r.match()) diagnoses.push({ fault: r.fault, likelihood: r.likelihood, severity: r.severity, checks: r.checks });
  }

  if (diagnoses.length === 0) {
    diagnoses.push({
      fault: 'General Hardware / Firmware Isolation Required',
      likelihood: 'Baseline',
      severity: 'info',
      checks: ['Verify power delivery & battery voltage.', 'Isolate minimal boot configuration.', 'Use Dead Phone Companion Bridge if phone is off.']
    });
  }

  return {
    deviceCategory,
    analyzedAt: new Date().toISOString(),
    diagnoses,
    healthScore: diagnoses.some((d) => d.severity === 'critical') ? 38 : diagnoses.some((d) => d.severity === 'warning') ? 65 : 85
  };
}

async function runVirusProbe() {
  const psScript = `
$ErrorActionPreference = 'SilentlyContinue'
$mp = Get-MpComputerStatus | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, AntivirusSignatureAge, QuickScanAge, FullScanAge, AntispywareEnabled
$threats = Get-MpThreatDetection | Select-Object -First 10 ThreatID, ProcessName, DomainUser, InitialDetectionTime, ActionSuccess, Resources
$runHKCU = Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'
$runHKLM = Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'
$procs = Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -match '\\\\Temp\\\\|\\\\AppData\\\\Local\\\\Temp|\\\\Users\\\\Public\\\\' } | Select-Object -First 15 ProcessId, Name, ExecutablePath
$netConn = Get-NetTCPConnection -State Established | Where-Object { $_.RemoteAddress -notmatch '^(127\\.|10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|::1|0\\.0\\.0\\.0)' } | Select-Object -First 20 LocalPort, RemoteAddress, RemotePort, OwningProcess
$suspPorts = Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -in @(4444, 5555, 1337, 31337, 6667, 9001, 12345) } | Select-Object LocalAddress, LocalPort, OwningProcess
[PSCustomObject]@{
  defender = $mp
  threats = @($threats)
  runHKCU = $runHKCU
  runHKLM = $runHKLM
  tempProcs = @($procs)
  foreignConnections = @($netConn)
  suspiciousListeners = @($suspPorts)
} | ConvertTo-Json -Depth 4
`;

  const res = await runPs(psScript, 18000);
  const findings = [];
  const recommendations = [];
  const alertsToRaise = [];
  let score = 100;

  let hostsEntries = [];
  try {
    const hostsPath = process.platform === 'win32' ? 'C:\\Windows\\System32\\drivers\\etc\\hosts' : '/etc/hosts';
    const content = fs.readFileSync(hostsPath, 'utf8');
    hostsEntries = content.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#') && !/^(127\.0\.0\.1|::1)\s+localhost$/i.test(l));
    if (hostsEntries.length > 0) {
      score -= 10;
      findings.push({ component: 'Hosts File Integrity', severity: 'warning', status: `${hostsEntries.length} Custom Entries`, detail: hostsEntries.slice(0, 4).join(' | ') });
      recommendations.push('Review custom entries in Windows hosts file for potential DNS hijacking.');
    } else {
      findings.push({ component: 'Hosts File Integrity', severity: 'ok', status: 'Clean', detail: 'No unauthorized domain redirects found.' });
    }
  } catch {}

  if (res.ok && res.data) {
    const d = res.data;
    const mp = d.defender;
    if (mp) {
      if (!mp.AntivirusEnabled || !mp.RealTimeProtectionEnabled) {
        score -= 30;
        const detail = `AntivirusEnabled=${mp.AntivirusEnabled}, RealTimeProtection=${mp.RealTimeProtectionEnabled}.`;
        findings.push({ component: 'Windows Defender Real-Time Shield', severity: 'critical', status: 'Disabled', detail });
        recommendations.push('Re-enable Microsoft Defender Real-Time Protection or verify active third-party EDR.');
        alertsToRaise.push({
          fingerprint: 'sec-defender-disabled',
          category: 'Security',
          severity: 'critical',
          title: 'Real-Time Antivirus Protection Disabled',
          details: detail,
          recommendation: 'Enable real-time protection immediately.'
        });
      } else {
        findings.push({ component: 'Windows Defender Real-Time Shield', severity: 'ok', status: 'Active', detail: `Real-time & Behavior Monitoring active. Signatures age: ${mp.AntivirusSignatureAge ?? 0} day(s).` });
      }
      if ((mp.AntivirusSignatureAge || 0) > 7) {
        score -= 10;
        findings.push({ component: 'AV Signature Definitions', severity: 'warning', status: `${mp.AntivirusSignatureAge} Days Old`, detail: 'Threat definitions are stale (>7 days old).' });
        recommendations.push('Update virus definitions (`Update-MpSignature`).');
      }
    }

    const threats = asArray(d.threats);
    if (threats.length > 0) {
      score -= Math.min(40, threats.length * 15);
      for (const t of threats.slice(0, 5)) {
        const detail = `ThreatID ${t.ThreatID} on process "${t.ProcessName || 'Unknown'}" (${t.ActionSuccess ? 'Action Taken' : 'Needs Review'}).`;
        findings.push({ component: 'Threat Detection History', severity: t.ActionSuccess ? 'warning' : 'critical', status: t.ActionSuccess ? 'Quarantined' : 'Active/Unresolved', detail });
        if (!t.ActionSuccess) {
          alertsToRaise.push({
            fingerprint: `sec-threat-${t.ThreatID}`,
            category: 'Security',
            severity: 'critical',
            title: `Unresolved Malware Detection (ID ${t.ThreatID})`,
            details: detail,
            recommendation: 'Isolate system from network and run Windows Defender Offline scan.'
          });
        }
      }
      recommendations.push('Review Defender Threat History and run a full offline scan.');
    } else {
      findings.push({ component: 'Threat Detection History', severity: 'ok', status: 'Zero Detections', detail: 'No recent Windows Defender malware detections logged.' });
    }

    const tempProcs = asArray(d.tempProcs);
    if (tempProcs.length > 0) {
      score -= Math.min(25, tempProcs.length * 8);
      for (const p of tempProcs) {
        findings.push({ component: `Suspicious Process Path: ${p.Name}`, severity: 'warning', status: `PID ${p.ProcessId}`, detail: `Executing from volatile path: ${p.ExecutablePath}` });
      }
      recommendations.push('Inspect executables running directly from Temp/Public folders.');
    } else {
      findings.push({ component: 'Temp Execution Guard', severity: 'ok', status: 'Clean', detail: 'No active processes executing out of Temp or Public folders.' });
    }

    const suspListeners = asArray(d.suspiciousListeners);
    if (suspListeners.length > 0) {
      score -= 25;
      for (const l of suspListeners) {
        findings.push({ component: `Flagged Listening Port :${l.LocalPort}`, severity: 'critical', status: `PID ${l.OwningProcess}`, detail: `Common backdoor port ${l.LocalPort} is listening.` });
      }
      alertsToRaise.push({
        fingerprint: `sec-port-${suspListeners.map((s) => s.LocalPort).join('-')}`,
        category: 'Security',
        severity: 'critical',
        title: 'Suspicious Backdoor Port Listening',
        details: `Port(s) ${suspListeners.map((s) => s.LocalPort).join(', ')} listening locally.`,
        recommendation: 'Terminate unauthorized binary immediately.'
      });
    }

    const extractRunEntries = (obj) => (!obj || typeof obj !== 'object') ? [] : Object.entries(obj).filter(([k]) => !k.startsWith('PS')).map(([name, cmd]) => ({ name, cmd: String(cmd) }));
    const startupItems = [...extractRunEntries(d.runHKCU), ...extractRunEntries(d.runHKLM)];
    findings.push({ component: 'Startup Persistence Entries', severity: startupItems.length > 15 ? 'warning' : 'ok', status: `${startupItems.length} Entries`, detail: startupItems.slice(0, 5).map((s) => s.name).join(', ') || 'None' });

    const foreign = asArray(d.foreignConnections);
    findings.push({ component: 'External Network Sessions', severity: 'info', status: `${foreign.length} Active`, detail: `Non-LAN established TCP sockets across ${new Set(foreign.map((f) => f.RemoteAddress)).size} remote IPs.` });

    if (recommendations.length === 0) recommendations.push('No active malware indicators detected on this host.');
    score = Math.max(5, Math.min(100, score));
    return {
      healthScore: score,
      status: score >= 85 ? 'Healthy' : score >= 60 ? 'Warning' : 'Critical',
      summary: `Checked Defender shield, ${threats.length} threat record(s), ${tempProcs.length} temp process(es), startup keys, hosts file & sockets.`,
      findings,
      recommendations,
      alertsToRaise,
      metrics: { defender: mp, threats, startupItems, tempProcs, foreignConnections: foreign, hostsEntries }
    };
  }

  return {
    healthScore: 75,
    status: 'Warning',
    summary: 'Hosts file checked; Defender CIM probe unavailable.',
    findings,
    recommendations: ['Verify security center manually.'],
    alertsToRaise,
    metrics: { hostsEntries }
  };
}

function inspectFileOrMalwareIndicators({ filePath = '', symptoms = [] }) {
  const results = { checkedAt: new Date().toISOString(), fileInspection: null, symptomAnalysis: null };

  if (filePath && filePath.trim()) {
    const target = filePath.trim();
    if (!fs.existsSync(target)) {
      results.fileInspection = { exists: false, error: `File not found on local system: ${target}` };
    } else {
      const stat = fs.statSync(target);
      const buf = fs.readFileSync(target);
      const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
      const magicHex = buf.subarray(0, 4).toString('hex').toUpperCase();
      const isPE = buf.subarray(0, 2).toString('ascii') === 'MZ';
      const isZIPorAPK = magicHex.startsWith('504B0304');
      const isPDF = buf.subarray(0, 4).toString('ascii') === '%PDF';
      const ext = path.extname(target).toLowerCase();
      const flags = [];
      if (isPE && !['.exe', '.dll', '.sys', '.scr', '.msi'].includes(ext)) flags.push(`CRITICAL: Windows executable (MZ) header disguised as "${ext}".`);
      if (/\.(pdf|jpg|png|docx|xlsx)\.(exe|scr|bat|vbs|ps1|js)$/i.test(target)) flags.push('HIGH RISK: Double extension masquerading pattern detected.');
      if (stat.size < 2048 && isPE) flags.push('Suspiciously small PE binary (<2 KB) — possible dropper.');
      if (fs.existsSync(`${target}:Zone.Identifier`)) flags.push('Downloaded from Internet (Zone.Identifier Mark-of-the-Web present).');

      results.fileInspection = {
        exists: true,
        fileName: path.basename(target),
        sizeBytes: stat.size,
        sha256,
        magicHeader: magicHex,
        detectedFormat: isPE ? 'Windows PE Executable (MZ)' : isZIPorAPK ? 'ZIP / APK / Office Container (PK)' : isPDF ? 'PDF Document' : 'Other Binary/Text',
        riskLevel: flags.some((f) => f.includes('CRITICAL') || f.includes('HIGH RISK')) ? 'High Risk' : flags.length > 0 ? 'Caution' : 'No Static Anomalies',
        flags
      };
    }
  }

  if (Array.isArray(symptoms) && symptoms.length > 0) {
    const joined = symptoms.join(' ').toLowerCase();
    const indicators = [];
    if (/popup|ad|redirect|browser hijack/.test(joined)) indicators.push({ type: 'Adware / Browser Hijacker', action: 'Remove malicious browser extensions, reset Chrome/Edge policies, and clear scheduled tasks.' });
    if (/battery drain|overheat.*idle|mobile data spike/.test(joined)) indicators.push({ type: 'Mobile Spyware / Rogue APK', action: 'Boot Android into Safe Mode, revoke Device Admin & Accessibility permissions from unknown apps, and uninstall suspicious APKs.' });
    if (/encrypted|ransom|extension changed/.test(joined)) indicators.push({ type: 'Ransomware Activity (URGENT)', action: 'Disconnect network IMMEDIATELY. Do NOT reboot; image drive for recovery.' });
    if (/antivirus disabled|task manager disabled/.test(joined)) indicators.push({ type: 'Trojan / Defense Evasion', action: 'Boot into WinRE or rescue USB environment and run offline AV scan.' });
    results.symptomAnalysis = indicators;
  }

  return results;
}

async function runSoftwareProbe() {
  const psScript = `
$ErrorActionPreference = 'SilentlyContinue'
$msiSvc = Get-Service msiserver | Select-Object Name, Status, StartType
$wuSvc = Get-Service wuauserv | Select-Object Name, Status, StartType
$rebootPending = (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') -or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired')
$dotNet4 = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full' -ErrorAction SilentlyContinue).Release
$vcpp = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' | Where-Object { $_.DisplayName -match 'Visual C\\+\\+|\\.NET|WebView2|Java|Python|Node\\.js' } | Select-Object -First 30 DisplayName, DisplayVersion, Publisher
$appErrs = Get-WinEvent -FilterHashtable @{LogName='Application'; Level=1,2} -MaxEvents 15 | Select-Object TimeCreated, Id, ProviderName, Message
[PSCustomObject]@{
  msiService = $msiSvc
  wuService = $wuSvc
  rebootPending = $rebootPending
  dotNet4Release = $dotNet4
  runtimes = @($vcpp)
  appErrors = @($appErrs)
} | ConvertTo-Json -Depth 4
`;

  const res = await runPs(psScript, 18000);
  const findings = [];
  const recommendations = [];
  const alertsToRaise = [];
  let score = 100;

  if (!res.ok || !res.data) {
    return {
      healthScore: 80,
      status: 'Warning',
      summary: 'Unable to query Windows Installer and Runtime registry hives.',
      findings: [{ component: 'Software Runtime Probe', severity: 'warning', status: 'Unavailable', detail: res.error || 'Probe failed' }],
      recommendations: ['Check permissions and run again.'],
      alertsToRaise: [],
      metrics: {}
    };
  }

  const d = res.data;
  const runtimes = asArray(d.runtimes);
  const appErrors = asArray(d.appErrors);

  if (d.rebootPending) {
    score -= 15;
    findings.push({ component: 'Windows Pending Reboot Lock', severity: 'warning', status: 'Reboot Required', detail: 'CBS/WindowsUpdate RebootPending flag is set — installers may fail with Error 1618/3010.' });
    recommendations.push('Restart the PC cleanly to clear pending servicing locks.');
    alertsToRaise.push({
      fingerprint: 'sw-reboot-pending',
      category: 'Software',
      severity: 'warning',
      title: 'Pending Reboot Blocking Software Installs',
      details: 'Windows servicing has a pending reboot lock.',
      recommendation: 'Restart workstation before deploying packages.'
    });
  } else {
    findings.push({ component: 'Pending Reboot Lock', severity: 'ok', status: 'Clear', detail: 'No servicing reboot locks detected.' });
  }

  const msiOk = d.msiService && d.msiService.StartType !== 'Disabled';
  if (!msiOk) {
    score -= 25;
    findings.push({ component: 'Windows Installer Service (msiserver)', severity: 'critical', status: 'Disabled', detail: 'msiserver is disabled — .msi installers cannot run.' });
    recommendations.push('Enable Windows Installer service (`sc config msiserver start= demand`).');
  } else {
    findings.push({ component: 'Windows Installer Service (msiserver)', severity: 'ok', status: d.msiService ? d.msiService.Status : 'Ready', detail: `StartType: ${d.msiService ? d.msiService.StartType : 'Manual'}` });
  }

  findings.push({ component: 'Detected Runtimes & Toolchains', severity: runtimes.length > 0 ? 'ok' : 'warning', status: `${runtimes.length} Found`, detail: runtimes.slice(0, 6).map((r) => `${r.DisplayName} (${r.DisplayVersion || '?'})`).join(' · ') || 'None matched.' });

  const crashCount = appErrors.filter((e) => [1000, 1026, 11708, 1603].includes(Number(e.Id))).length;
  if (crashCount > 0) {
    score -= Math.min(25, crashCount * 6);
    for (const ev of appErrors.slice(0, 5)) {
      findings.push({ component: `App Fault (${ev.ProviderName})`, severity: 'warning', status: `Event ${ev.Id}`, detail: String(ev.Message || '').slice(0, 220) });
    }
    recommendations.push('Inspect failing application crashes (Event ID 1000/1026) for missing DLLs or .NET runtime faults.');
  } else {
    findings.push({ component: 'Application Crash Log', severity: 'ok', status: 'Clean', detail: 'No fatal Application Error / MSI failure events in recent entries.' });
  }

  if (recommendations.length === 0) recommendations.push('Installer services and core runtime environment look healthy.');
  score = Math.max(10, Math.min(100, score));
  return {
    healthScore: score,
    status: score >= 85 ? 'Healthy' : score >= 60 ? 'Warning' : 'Critical',
    summary: `Checked installer services, reboot locks, ${runtimes.length} core runtimes & ${appErrors.length} Application Error events.`,
    findings,
    recommendations,
    alertsToRaise,
    metrics: { rebootPending: d.rebootPending, msiService: d.msiService, wuService: d.wuService, dotNet4Release: d.dotNet4Release, runtimes, appErrors: appErrors.slice(0, 10) }
  };
}

async function analyzeAppBlocker({ appName = 'Target Application', platform = 'Windows', errorInput = '', installerPath = '', requiredPort = '', minRamGB = '', minDiskGB = '', requiredArch = '' }) {
  const errText = String(errorInput || '').trim();
  const lowErr = errText.toLowerCase();
  const blockers = [];
  const fixes = [];
  const localChecks = [];
  const telemetry = getLiveTelemetry();

  if (platform === 'Windows') {
    if (minRamGB && Number(minRamGB) > telemetry.totalMemGB) {
      blockers.push({ reason: 'Insufficient System RAM', severity: 'critical', evidence: `${appName} requires ${minRamGB} GB RAM, host has ${telemetry.totalMemGB} GB.` });
      fixes.push('Upgrade RAM or close heavy background apps.');
    } else if (minRamGB) {
      localChecks.push(`RAM OK: ${telemetry.totalMemGB} GB >= ${minRamGB} GB required.`);
    }

    if (requiredArch && requiredArch.toLowerCase().includes('x64') && telemetry.arch !== 'x64') {
      blockers.push({ reason: 'CPU Architecture Mismatch', severity: 'critical', evidence: `Requires x64, host is ${telemetry.arch}.` });
      fixes.push('Download the matching architecture build.');
    }

    if (minDiskGB) {
      const diskRes = await runPs(`(Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'").FreeSpace`, 6000);
      if (diskRes.ok && typeof diskRes.data === 'number') {
        const freeGB = Number((diskRes.data / 1e9).toFixed(2));
        if (freeGB < Number(minDiskGB)) {
          blockers.push({ reason: 'Insufficient Free Disk Space on C:', severity: 'critical', evidence: `${freeGB} GB free on C:, ${minDiskGB} GB required.` });
          fixes.push('Free space on C: or install to a secondary volume.');
        } else {
          localChecks.push(`Disk Space OK: ${freeGB} GB free >= ${minDiskGB} GB required.`);
        }
      }
    }

    if (requiredPort && /^\d+$/.test(String(requiredPort).trim())) {
      const portNum = Number(String(requiredPort).trim());
      const portRes = await runPs(`Get-NetTCPConnection -LocalPort ${portNum} -State Listen -ErrorAction SilentlyContinue | Select-Object LocalAddress, LocalPort, OwningProcess | ConvertTo-Json`, 6000);
      const listeners = asArray(portRes.ok ? portRes.data : null);
      if (listeners.length > 0) {
        blockers.push({ reason: `Port Conflict on TCP :${portNum}`, severity: 'critical', evidence: `Port ${portNum} is bound by PID ${listeners[0].OwningProcess}.` });
        fixes.push(`Stop conflicting PID ${listeners[0].OwningProcess} or change ${appName} port.`);
      } else {
        localChecks.push(`Port :${portNum} is free.`);
      }
    }

    if (installerPath && installerPath.trim()) {
      const target = installerPath.trim();
      if (!fs.existsSync(target)) {
        blockers.push({ reason: 'Installer Path Not Found', severity: 'warning', evidence: `Local file missing at "${target}".` });
      } else {
        const stat = fs.statSync(target);
        if (stat.size === 0) {
          blockers.push({ reason: 'Corrupted / Empty Installer (0 Bytes)', severity: 'critical', evidence: `"${target}" is 0 bytes.` });
          fixes.push('Re-download installer and verify SHA-256.');
        } else {
          localChecks.push(`Installer found (${(stat.size / 1e6).toFixed(2)} MB).`);
        }
        if (fs.existsSync(`${target}:Zone.Identifier`)) {
          blockers.push({ reason: 'Windows Mark-of-the-Web (SmartScreen Block)', severity: 'warning', evidence: `"${path.basename(target)}" has Internet Zone.Identifier stream.` });
          fixes.push(`Run: Unblock-File -Path "${target}"`);
        }
      }
    }
  }

  const errorPatterns = [
    { test: () => /0x80070643|1603|fatal error during installation/.test(lowErr), reason: 'Windows Installer Fatal Error (1603 / 0x80070643)', severity: 'critical', evidence: 'Leftover previous install, locked service/file, pending reboot, or insufficient SYSTEM permissions on Temp/ProgramData.', fix: '1) Reboot PC. 2) Run as Administrator. 3) Verify SYSTEM Full Control on C:\\Windows\\Temp. 4) Clean orphaned MSI key.' },
    { test: () => /1618|another installation is already in progress/.test(lowErr), reason: 'Concurrent MSI Mutex Lock (Error 1618)', severity: 'warning', evidence: 'Another msiexec.exe update holds the installer lock.', fix: 'Wait 2 minutes or restart `msiserver` after checking Task Manager for stuck msiexec.exe.' },
    { test: () => /0x80070005|access is denied|elevation|uac|eperm/.test(lowErr), reason: 'Permission / UAC / Controlled Folder Access Block (0x80070005)', severity: 'critical', evidence: 'Installer lacks write permission or Defender Controlled Folder Access blocked it.', fix: 'Run as Administrator and check Controlled Folder Access logs.' },
    { test: () => /vcruntime|msvcp140|api-ms-win-crt|0xc000007b|side-by-side/.test(lowErr), reason: 'Missing or Mismatched C++ / CRT Runtime (0xc000007b / VCRUNTIME140)', severity: 'critical', evidence: 'Needs Visual C++ 2015–2022 Redistributable (or mixed 32/64-bit DLLs).', fix: 'Install BOTH x86 and x64 Visual C++ 2015–2022 Redistributable packages.' },
    { test: () => /\.net|clr|0x80008083|framework.*required|to run this application/.test(lowErr), reason: 'Missing .NET Runtime Version', severity: 'critical', evidence: 'Target app requires specific .NET Desktop Runtime or .NET Framework 4.8.', fix: 'Run `winget install Microsoft.DotNet.DesktopRuntime.8` or enable .NET 3.5/4.8.' },
    { test: () => /this app can't run on your pc|not a valid win32|unsupported 16-bit/.test(lowErr), reason: 'Binary Architecture Mismatch or Corrupted Download', severity: 'critical', evidence: 'Wrong architecture (x86/x64/ARM64), non-Windows binary, or truncated download.', fix: 'Verify OS architecture and re-download matching Windows build.' },
    { test: () => /smartscreen|windows protected your pc|applocker|blocked by group policy|organization/.test(lowErr), reason: 'SmartScreen or IT Policy (AppLocker/GPO) Block', severity: 'warning', evidence: 'Unsigned binary blocked by SmartScreen or organization AppLocker policy.', fix: 'Verify digital signature; request IT AppLocker approval or click More Info > Run Anyway.' },
    { test: () => /install_failed_version_downgrade|app not installed.*conflict|signature/.test(lowErr), reason: 'Android Package Signature / Version Conflict', severity: 'critical', evidence: 'Differently signed or newer version already installed.', fix: 'Uninstall existing package cleanly (`adb uninstall <pkg>`) before installing.' },
    { test: () => /no_matching_abis|parse error|there was a problem parsing the package/.test(lowErr), reason: 'Android API / CPU ABI Mismatch or Corrupt APK', severity: 'critical', evidence: 'APK minSdkVersion exceeds Android OS or lacks `arm64-v8a` libs.', fix: 'Install universal or `arm64-v8a` APK matching phone Android version.' },
    { test: () => /unable to verify app|untrusted enterprise|integrity could not be verified/.test(lowErr), reason: 'iOS Certificate / Provisioning Profile Revoked', severity: 'critical', evidence: 'Apple online verification failed or cert expired.', fix: 'Check Settings > General > VPN & Device Management to trust profile or re-sign.' },
    { test: () => /damaged and can't be opened|unidentified developer|gatekeeper/.test(lowErr), reason: 'macOS Gatekeeper Quarantine Block', severity: 'warning', evidence: 'Unsigned/un-notarized app or missing Rosetta 2.', fix: 'Right-click > Open or install Rosetta 2 (`softwareupdate --install-rosetta`).' },
    { test: () => /tpm|secure boot|directx|vulkan|opengl|shader model/.test(lowErr), reason: 'Missing Hardware Security or GPU Feature (TPM 2.0 / DirectX)', severity: 'critical', evidence: 'Enforces TPM 2.0, Secure Boot, or DirectX 12/Vulkan.', fix: 'Enable TPM 2.0 & Secure Boot in BIOS and update GPU drivers.' },
    { test: () => /port.*in use|eaddrinuse|address already in use/.test(lowErr), reason: 'TCP/UDP Port Already Bound', severity: 'warning', evidence: 'Another daemon already listens on the required port.', fix: 'Run `netstat -ano | findstr :<port>` and stop conflicting service.' }
  ];

  for (const p of errorPatterns) {
    if (p.test()) {
      blockers.push({ reason: p.reason, severity: p.severity, evidence: p.evidence });
      fixes.push(p.fix);
    }
  }

  if (blockers.length === 0) {
    blockers.push({
      reason: 'No Automatic Blocker Signature Matched',
      severity: 'info',
      evidence: errText ? `Analyzed "${errText}". No RAM/Disk/Port mismatch on this host.` : 'Provide an error code, port, or local installer path for deeper matching.'
    });
    fixes.push('Inspect Event Viewer > Application Logs and run `msiexec /i setup.msi /l*v install.log` for verbose error tracing.');
  }

  return {
    appName,
    platform,
    analyzedAt: new Date().toISOString(),
    canInstallOrRun: !blockers.some((b) => b.severity === 'critical'),
    blockers,
    fixes,
    localChecks,
    healthScore: blockers.some((b) => b.severity === 'critical') ? 40 : blockers.some((b) => b.severity === 'warning') ? 70 : 95
  };
}

function probeTcpPort(host, port, timeoutMs = 2500) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = new net.Socket();
    let settled = false;
    const done = (open, reason) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ port, open, latencyMs: open ? Date.now() - start : null, reason });
    };
    socket.setTimeout(timeoutMs);
    socket.on('connect', () => done(true, 'Open'));
    socket.on('timeout', () => done(false, 'Timeout'));
    socket.on('error', (err) => done(false, err.code || err.message));
    socket.connect(port, host);
  });
}

function inspectTls(host, port = 443, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = tls.connect(
      { host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: false, timeout: timeoutMs },
      () => {
        const cert = socket.getPeerCertificate();
        const authorized = socket.authorized;
        const authError = socket.authorizationError;
        const protocol = socket.getProtocol();
        const cipher = socket.getCipher();
        socket.end();
        if (!cert || !cert.subject) return resolve({ ok: false, error: 'No TLS certificate presented' });
        const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
        const daysRemaining = validTo ? Math.floor((validTo.getTime() - Date.now()) / (1000 * 60 * 60 * 24)) : null;
        resolve({
          ok: true,
          latencyMs: Date.now() - start,
          authorized,
          authError: authError || null,
          protocol,
          cipher: cipher ? cipher.name : null,
          subjectCN: cert.subject.CN || '',
          issuerO: cert.issuer ? cert.issuer.O || cert.issuer.CN : '',
          validFrom: cert.valid_from,
          validTo: cert.valid_to,
          daysRemaining
        });
      }
    );
    socket.on('timeout', () => { socket.destroy(); resolve({ ok: false, error: 'TLS timeout' }); });
    socket.on('error', (err) => resolve({ ok: false, error: err.code || err.message }));
  });
}

async function runNetworkProbe({ targetHost = '1.1.1.1', ports = [80, 443, 53], includeTrace = false } = {}) {
  const cleanHost = String(targetHost || '1.1.1.1').trim().replace(/^https?:\/\//i, '').split('/')[0].split(':')[0];
  if (!/^[a-zA-Z0-9.-]{1,253}$/.test(cleanHost)) throw new Error('Invalid target hostname or IP address.');

  const findings = [];
  const recommendations = [];
  const alertsToRaise = [];
  let score = 100;

  const netCfgPs = `
$ErrorActionPreference = 'SilentlyContinue'
$cfg = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null -or $_.NetAdapter.Status -eq 'Up' } | Select-Object -First 6 InterfaceAlias, InterfaceDescription, @{n='IPv4';e={$_.IPv4Address.IPAddress}}, @{n='Gateway';e={$_.IPv4DefaultGateway.NextHop}}, @{n='DNS';e={$_.DNSServer.ServerAddresses}}
$adapters = Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed, DriverVersion
$listen = Get-NetTCPConnection -State Listen | Select-Object -First 25 LocalAddress, LocalPort, OwningProcess
[PSCustomObject]@{ cfg = @($cfg); adapters = @($adapters); listeners = @($listen) } | ConvertTo-Json -Depth 4
`;
  const [nicRes, pingRes] = await Promise.all([
    runPs(netCfgPs, 10000),
    runCmd('ping', process.platform === 'win32' ? ['-n', '4', '-w', '1500', cleanHost] : ['-c', '4', cleanHost], 10000)
  ]);

  const adapters = nicRes.ok && nicRes.data ? asArray(nicRes.data.cfg) : [];
  const allNics = nicRes.ok && nicRes.data ? asArray(nicRes.data.adapters) : [];
  const listeners = nicRes.ok && nicRes.data ? asArray(nicRes.data.listeners) : [];

  if (adapters.length === 0) {
    score -= 25;
    findings.push({ component: 'Local Network Uplink', severity: 'critical', status: 'No Active Uplink', detail: 'No active IPv4 adapter with a default gateway found.' });
    recommendations.push('Verify Ethernet cable, Wi-Fi connection, or run `ipconfig /renew`.');
  } else {
    for (const a of adapters) {
      findings.push({
        component: `NIC: ${a.InterfaceAlias}`,
        severity: 'ok',
        status: 'Connected',
        detail: `IP: ${asArray(a.IPv4).join(', ') || 'None'} · Gateway: ${asArray(a.Gateway).join(', ') || 'None'} · DNS: ${asArray(a.DNS).slice(0, 3).join(', ') || 'None'}`
      });
    }
  }

  let dnsResult = { resolved: false, addresses: [], latencyMs: null, error: null };
  if (!net.isIP(cleanHost)) {
    const dnsStart = Date.now();
    try {
      const addrs = await dns.promises.resolve4(cleanHost);
      dnsResult = { resolved: true, addresses: addrs, latencyMs: Date.now() - dnsStart, error: null };
      findings.push({ component: `DNS Resolution (${cleanHost})`, severity: dnsResult.latencyMs > 300 ? 'warning' : 'ok', status: `${dnsResult.latencyMs} ms`, detail: `Resolved to: ${addrs.slice(0, 4).join(', ')}` });
      if (dnsResult.latencyMs > 300) { score -= 8; recommendations.push('DNS resolution is slow (>300ms). Test 1.1.1.1 or 8.8.8.8.'); }
    } catch (err) {
      score -= 25;
      dnsResult = { resolved: false, addresses: [], latencyMs: Date.now() - dnsStart, error: err.code || err.message };
      findings.push({ component: `DNS Resolution (${cleanHost})`, severity: 'critical', status: 'Failed', detail: `DNS lookup failed: ${dnsResult.error}` });
      recommendations.push('Flush DNS (`ipconfig /flushdns`) and verify port 53 reachability.');
      alertsToRaise.push({ fingerprint: `net-dns-${cleanHost}`, category: 'Network', severity: 'critical', title: `DNS Failure for ${cleanHost}`, details: dnsResult.error, recommendation: 'Verify local DNS forwarder.' });
    }
  } else {
    dnsResult = { resolved: true, addresses: [cleanHost], latencyMs: 0, error: null };
  }

  const pingStats = { raw: pingRes.stdout, packetLossPct: null, avgMs: null };
  if (pingRes.stdout) {
    const lossMatch = pingRes.stdout.match(/(\d+)%\s*(?:packet\s+)?loss/i);
    const avgMatch = pingRes.stdout.match(/Average\s*=\s*(\d+)ms/i) || pingRes.stdout.match(/=\s*[\d.]+\/([\d.]+)\//);
    pingStats.packetLossPct = lossMatch ? Number(lossMatch[1]) : null;
    pingStats.avgMs = avgMatch ? Number(avgMatch[1]) : null;
    if (pingStats.packetLossPct !== null && pingStats.packetLossPct > 0) {
      const sev = pingStats.packetLossPct >= 50 ? 'critical' : 'warning';
      score -= pingStats.packetLossPct >= 50 ? 25 : 12;
      findings.push({ component: `ICMP Ping (${cleanHost})`, severity: sev, status: `${pingStats.packetLossPct}% Loss`, detail: `Avg RTT: ${pingStats.avgMs !== null ? pingStats.avgMs + ' ms' : 'N/A'}` });
      recommendations.push('Packet loss detected — inspect Wi-Fi signal or Ethernet cabling.');
    } else if (pingStats.avgMs !== null) {
      findings.push({ component: `ICMP Ping (${cleanHost})`, severity: pingStats.avgMs > 180 ? 'warning' : 'ok', status: `${pingStats.avgMs} ms · 0% Loss`, detail: '4 echo replies received cleanly.' });
    }
  }

  const cleanPorts = (Array.isArray(ports) ? ports : [80, 443, 53]).map((p) => Number(p)).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535).slice(0, 12);
  const portResults = await Promise.all(cleanPorts.map((p) => probeTcpPort(cleanHost, p)));
  const openPorts = portResults.filter((r) => r.open);
  findings.push({ component: `TCP Port Probe (${cleanHost})`, severity: openPorts.length > 0 ? 'ok' : 'warning', status: `${openPorts.length}/${portResults.length} Open`, detail: portResults.map((r) => `:${r.port} ${r.open ? `OPEN (${r.latencyMs}ms)` : r.reason}`).join(' | ') });

  let tlsInfo = null;
  if (portResults.some((p) => p.port === 443 && p.open)) {
    tlsInfo = await inspectTls(cleanHost, 443);
    if (tlsInfo.ok) {
      const expiring = tlsInfo.daysRemaining !== null && tlsInfo.daysRemaining < 14;
      if (!tlsInfo.authorized || expiring) score -= 12;
      findings.push({ component: `TLS Certificate (${cleanHost}:443)`, severity: !tlsInfo.authorized || expiring ? 'warning' : 'ok', status: tlsInfo.authorized ? `${tlsInfo.protocol} · ${tlsInfo.daysRemaining}d left` : `Untrusted (${tlsInfo.authError})`, detail: `CN=${tlsInfo.subjectCN} · Issuer=${tlsInfo.issuerO}` });
    }
  }

  let traceOutput = null;
  if (includeTrace) {
    const tr = await runCmd('tracert', ['-d', '-h', '8', '-w', '700', cleanHost], 12000);
    traceOutput = tr.stdout || tr.stderr || 'Traceroute timed out.';
  }

  if (recommendations.length === 0) recommendations.push(`Network path, DNS, and probed ports to ${cleanHost} are responsive.`);
  score = Math.max(5, Math.min(100, score));
  return {
    healthScore: score,
    status: score >= 85 ? 'Healthy' : score >= 60 ? 'Warning' : 'Critical',
    summary: `Probed ${adapters.length} active NIC(s) (${allNics.length} total adapters) and ${cleanHost}.`,
    findings,
    recommendations,
    alertsToRaise,
    metrics: { targetHost: cleanHost, adapters, allNics, dnsResult, pingStats, portResults, tlsInfo, listeners, traceOutput }
  };
}

module.exports = {
  getLiveTelemetry,
  runHardwareProbe,
  runLagCauseProbe,
  probeUsbConnectedDevices,
  probeUsbConnectedPhones: probeUsbConnectedDevices,
  analyzeDeadDeviceEvidence,
  analyzeDeadPhoneEvidence: analyzeDeadDeviceEvidence,
  analyzeDeviceSymptoms,
  runVirusProbe,
  inspectFileOrMalwareIndicators,
  runSoftwareProbe,
  analyzeAppBlocker,
  runNetworkProbe
};
