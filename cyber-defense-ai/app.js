(function () {
  'use strict';

  const Engine = window.CyberDefenseEngine;
  const AIModules = window.CyberDefenseAIModules;
  if (!Engine) {
    console.error('CyberDefenseEngine no se cargó correctamente.');
    return;
  }

  const ICONS = {
    server: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/><line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/></svg>',
    shield: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    alert: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>',
    database: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/></svg>',
    check: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="#10b981" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>',
    bot: '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 8V4H8"/><rect width="16" height="12" x="4" y="8" rx="2"/><path d="M2 14h2"/><path d="M20 14h2"/><path d="M15 13v2"/><path d="M9 13v2"/></svg>'
  };

  const state = {
    rules: Engine.DEFAULT_RULES.map((r) => ({ ...r })),
    thresholds: { ...Engine.DEFAULT_THRESHOLDS },
    pendingGAThresholds: null,
    debugMode: true,
    eventsAnalyzed: 148200,
    neutralized: 34,
    warnings: 4,
    critical: 0,
    vulnerabilityPct: 34,
    attackedIp: '192.168.1.15',
    trafficSeries: [0.65, 0.72, 0.68, 0.81, 0.76, 0.92, 1.15, 0.98, 1.42, 1.84, 1.38, 1.24],
    incidentHistory: [],
    rawLogs: [
      '[14:30:02] auth.log sshd[4821]: Failed password for invalid user admin from 185.220.101.4 port 51234 ssh2',
      '[14:30:15] auth.log sshd[4829]: Failed password for root from 185.220.101.4 port 51290 ssh2 (x45/min -> 192.168.1.15:22)',
      '[14:30:40] snort[1102]: [1:2001219:20] ET SCAN Potential SSH Scan OUTBOUND',
      '[14:31:05] firewall[901]: RATE_LIMIT_EXCEEDED CIDR=185.220.101.0/24 rps=42'
    ],
    nodes: [
      { id: 'fw', icon: 'shield', name: 'Firewall Edge', ip: '192.168.1.1', status: 'ONLINE', cpu: 34, latency: '8ms' },
      { id: 'waf', icon: 'shield', name: 'WAF Web', ip: '10.0.0.12', status: 'ONLINE', cpu: 46, latency: '9ms' },
      { id: 'ssh', icon: 'server', name: 'SRV-SSH', ip: '192.168.1.15', status: 'ALERTA', cpu: 84, latency: '19ms' },
      { id: 'db', icon: 'database', name: 'DB-Core', ip: '10.0.0.45', status: 'ONLINE', cpu: 52, latency: '14ms' }
    ],
    lastTraces: []
  };

  const els = {
    sidebarNav: document.getElementById('sidebarNav'),
    consoleFeed: document.getElementById('consoleFeed'),
    consoleForm: document.getElementById('consoleForm'),
    consoleInput: document.getElementById('consoleInput'),
    logFileInput: document.getElementById('logFileInput'),
    trafficChart: document.getElementById('trafficChart'),
    trafficValue: document.getElementById('trafficValue'),
    eventsAnalyzed: document.getElementById('eventsAnalyzed'),
    kpiNeutralized: document.getElementById('kpiNeutralized'),
    kpiWarnings: document.getElementById('kpiWarnings'),
    kpiCritical: document.getElementById('kpiCritical'),
    vulnPct: document.getElementById('vulnPct'),
    vulnGaugeArc: document.getElementById('vulnGaugeArc'),
    threatBanner: document.getElementById('threatBanner'),
    threatLevelBadge: document.getElementById('threatLevelBadge'),
    topologyStage: document.getElementById('topologyStage'),
    topologyStatusText: document.getElementById('topologyStatusText'),
    topRulesCount: document.getElementById('topRulesCount'),
    navRulesBadge: document.getElementById('navRulesBadge'),
    btnResetDemo: document.getElementById('btnResetDemo'),
    sidebarThresholds: document.getElementById('sidebarThresholds'),
    btnToggleDebug: document.getElementById('btnToggleDebug'),
    btnClearConsole: document.getElementById('btnClearConsole'),
    btnExportTrace: document.getElementById('btnExportTrace'),
    btnUpdateHeuristics: document.getElementById('btnUpdateHeuristics'),
    rulesTableWrap: document.getElementById('rulesTableWrap'),
    threatsList: document.getElementById('threatsList'),
    telemetryBox: document.getElementById('telemetryBox'),
    nodesGrid: document.getElementById('nodesGrid'),
    aboutModal: document.getElementById('aboutModal'),
    btnAboutModal: document.getElementById('btnAboutModal'),
    btnCloseModal: document.getElementById('btnCloseModal'),
    toastContainer: document.getElementById('toastContainer')
  };

  function showToast(message) {
    const toast = document.createElement('div');
    toast.className = 'toast';
    toast.textContent = message;
    els.toastContainer.appendChild(toast);
    setTimeout(() => toast.remove(), 3400);
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  function formatNumber(n) {
    return n.toLocaleString('en-US');
  }

  function pad2(n) {
    return String(n).padStart(2, '0');
  }

  function nowTime() {
    const d = new Date();
    return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  }

  function renderMetrics() {
    els.eventsAnalyzed.textContent = formatNumber(state.eventsAnalyzed);
    els.kpiNeutralized.textContent = pad2(state.neutralized);
    els.kpiWarnings.textContent = pad2(state.warnings);
    els.kpiCritical.textContent = pad2(state.critical);
    els.vulnPct.textContent = `${state.vulnerabilityPct}%`;

    const enabledCount = state.rules.filter((r) => r.enabled).length;
    els.topRulesCount.textContent = `${enabledCount} Reglas Activas`;
    if (els.navRulesBadge) els.navRulesBadge.textContent = enabledCount;
    els.sidebarThresholds.textContent = `SSH >= ${state.thresholds.sshMaxFailures} · DDoS > ${state.thresholds.ddosMaxRps} rps`;

    const circumference = 301.6;
    const offset = circumference - (state.vulnerabilityPct / 100) * circumference;
    els.vulnGaugeArc.style.strokeDashoffset = offset.toFixed(1);

    if (state.critical === 0) {
      els.threatBanner.classList.add('safe');
      els.threatLevelBadge.textContent = 'Estable';
    } else {
      els.threatBanner.classList.remove('safe');
      els.threatLevelBadge.textContent = state.critical > 2 ? 'Riesgo Alto' : 'Riesgo Medio';
    }
  }

  function renderTopology() {
    const attackedIdx =
      state.critical > 0
        ? state.nodes.findIndex((n) => n.ip === state.attackedIp)
        : -1;

    const html = state.nodes
      .map((node, idx) => {
        const isAttacked = idx === attackedIdx;
        const cls = isAttacked ? 'attacked' : node.status === 'MITIGADO' ? 'shielded' : '';
        // Iluminar el enlace de entrada hacia el nodo atacado (desde el exterior -> Firewall -> WAF -> destino)
        const linkDanger = attackedIdx > 0 && idx < attackedIdx ? 'danger' : '';
        const connector = idx < state.nodes.length - 1 ? `<div class="topo-link ${linkDanger}"></div>` : '';
        const iconSvg = isAttacked ? ICONS.alert : ICONS[node.icon] || ICONS.server;
        const statusText = isAttacked ? 'En alerta' : node.status === 'MITIGADO' ? 'Mitigado' : 'Protegido';
        return `
          <div class="topo-node ${cls}">
            <div class="topo-node-top">
              <span>${iconSvg}</span>
              <span class="topo-name">${escapeHtml(node.name)}</span>
            </div>
            <span class="topo-ip">${node.ip}</span>
            <span class="topo-status">${statusText}</span>
          </div>
          ${connector}
        `;
      })
      .join('');

    els.topologyStage.innerHTML = html;
    els.topologyStatusText.textContent =
      state.critical > 0 && state.attackedIp
        ? `Alerta activa en ${state.attackedIp}`
        : 'Todos los nodos protegidos';
  }

  function renderTrafficChart() {
    const data = state.trafficSeries;
    const width = 340;
    const height = 105;
    const max = Math.max(...data, 2.0);
    const stepX = width / (data.length - 1);

    const coords = data.map((val, idx) => ({
      x: Number((idx * stepX).toFixed(1)),
      y: Number((height - 12 - (val / max) * (height - 24)).toFixed(1)),
      val
    }));

    const points = coords.map((p) => `${p.x},${p.y}`);
    const areaPoints = `0,${height} ${points.join(' ')} ${width},${height}`;

    const gridLines = [26, 54, 82]
      .map((gy) => `<line x1="0" y1="${gy}" x2="${width}" y2="${gy}" stroke="rgba(255,255,255,0.06)" stroke-width="1" />`)
      .join('');

    const dots = coords
      .map((p) => {
        const isSpike = p.val >= 1.5;
        return `<circle cx="${p.x}" cy="${p.y}" r="${isSpike ? 3.8 : 2.3}" fill="${isSpike ? '#ef4444' : '#3b82f6'}" stroke="#0c0c0f" stroke-width="1.2" />`;
      })
      .join('');

    els.trafficChart.innerHTML = `
      <defs>
        <linearGradient id="areaGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#3b82f6" stop-opacity="0.28" />
          <stop offset="100%" stop-color="#3b82f6" stop-opacity="0.01" />
        </linearGradient>
      </defs>
      ${gridLines}
      <polygon points="${areaPoints}" fill="url(#areaGrad)" />
      <polyline points="${points.join(' ')}" fill="none" stroke="#3b82f6" stroke-width="2" />
      ${dots}
    `;

    const latest = data[data.length - 1];
    els.trafficValue.textContent = `${latest.toFixed(2)} Gbps`;
  }

  function renderDiagnosisEntry(inputText, result) {
    const wrapper = document.createElement('div');
    wrapper.style.display = 'flex';
    wrapper.style.flexDirection = 'column';
    wrapper.style.gap = '10px';

    const facts = result.workingMemory;
    const tags = [];
    if (facts.targetIp || facts.sourceIp) tags.push(`IP ${facts.targetIp || facts.sourceIp}`);
    if (facts.port) tags.push(`Puerto ${facts.port} (${facts.protocol})`);
    if (facts.failedAttempts) tags.push(`${facts.failedAttempts} fallos`);

    const userBanner = document.createElement('div');
    userBanner.className = 'msg-user';
    userBanner.innerHTML = `
      <div>
        <div class="msg-user-meta">EVENTO ANALIZADO · ${nowTime()} · ${result.latencyMs}ms</div>
        <div>${escapeHtml(inputText)}</div>
      </div>
      ${tags.length ? `<div class="msg-tags">${tags.map((t) => `<span class="fact-pill">${escapeHtml(t)}</span>`).join('')}</div>` : ''}
    `;

    const neuralScore = AIModules
      ? AIModules.predictNeuralAnomaly(facts)
      : { scorePct: 50, label: 'NORMAL' };

    const ruleFormula = result.primaryRule
      ? result.primaryRule.ruleFormula
      : 'Sin regla crítica disparada en esta consulta.';

    const wmDisplay = {
      sourceIp: facts.sourceIp,
      targetIp: facts.targetIp,
      port: facts.port,
      protocol: facts.protocol,
      failedAttempts: facts.failedAttempts,
      reqPerSec: facts.reqPerSec,
      umbralesActivos: state.thresholds
    };

    const actionsHtml =
      result.actions && result.actions.length
        ? result.actions
            .map((act) => {
              const btnClass = act.style === 'danger' ? 'btn-danger' : 'btn-secondary';
              return `<button class="btn btn-sm ${btnClass} action-btn" data-action-id="${act.id}">${escapeHtml(act.label)}</button>`;
            })
            .join('')
        : '';

    const traceSummary =
      state.debugMode && result.trace.length > 0
        ? result.trace.map((t) => `Pasada ${t.pass}: ${t.ruleId} (FC=${t.cf})`).join(' → ')
        : 'Evaluación directa';

    const agentHtml = result.assistantMessage
      ? `<div class="agent-bubble">
          <div class="agent-avatar">${ICONS.bot}</div>
          <div>
            <div class="agent-label">Agente de Defensa</div>
            <div class="agent-text">${escapeHtml(result.assistantMessage)}</div>
          </div>
        </div>`
      : '';

    const followUpsHtml =
      result.followUps && result.followUps.length
        ? `<div class="followups-row">
            <span class="followup-label">¿Cómo seguimos?</span>
            ${result.followUps
              .map((q) => `<button type="button" class="followup-btn" data-followup="${escapeHtml(q)}">${escapeHtml(q)}</button>`)
              .join('')}
          </div>`
        : '';

    const isHelp = result.status === 'ASSISTANT_HELP';

    const aiCard = document.createElement('div');
    aiCard.className = 'msg-ai';
    aiCard.innerHTML = `
      ${agentHtml}
      ${
        isHelp
          ? ''
          : `<div class="diag-top-row">
              <div class="diag-headline">
                ${result.status === 'THREAT_DETECTED' ? ICONS.alert : ICONS.check}
                <span>${escapeHtml(result.diagnosis)}</span>
              </div>
              <div class="confidence-meters">
                <div class="meter-box">
                  <div class="meter-head"><span>Certeza MYCIN</span><span class="text-cyan">${result.certaintyFactorPct}%</span></div>
                  <div class="meter-bar"><div class="meter-fill-blue" style="width:${result.certaintyFactorPct}%"></div></div>
                </div>
                <div class="meter-box">
                  <div class="meter-head"><span>Score Red MLP</span><span class="text-amber">${neuralScore.scorePct}%</span></div>
                  <div class="meter-bar"><div class="meter-fill-amber" style="width:${neuralScore.scorePct}%"></div></div>
                </div>
              </div>
            </div>

            <div class="pipeline-strip">
              <div class="pipe-step">
                <div class="pipe-step-title">01 · MEMORIA DE TRABAJO</div>
                <div>${escapeHtml(facts.targetIp || facts.sourceIp || 'Red Local')} · ${facts.port ? 'Puerto ' + facts.port : 'Telemetría'}</div>
              </div>
              <div class="pipe-step">
                <div class="pipe-step-title">02 · FORWARD CHAINING</div>
                <div>${escapeHtml(traceSummary)}</div>
              </div>
              <div class="pipe-step">
                <div class="pipe-step-title">03 · CLASIFICADOR MLP</div>
                <div>${neuralScore.label} (${neuralScore.scorePct}%)</div>
              </div>
              <div class="pipe-step">
                <div class="pipe-step-title">04 · REMEDIACIÓN</div>
                <div>${result.actions.length ? result.actions.length + ' acciones sugeridas' : 'Monitoreo continuo'}</div>
              </div>
            </div>

            <div class="diag-columns">
              <div class="evidence-box">
                <div class="evidence-label">Evidencia y Recomendación</div>
                <p style="margin-bottom:6px;">${escapeHtml(result.evidence)}</p>
                <p style="color:#a1a1aa;font-size:12.5px;"><strong style="color:#f4f4f5;">Acción:</strong> ${escapeHtml(result.recommendation)}</p>
              </div>
              <div class="evidence-box">
                <div class="evidence-label">Regla Lógica Disparada ${result.primaryRule ? '(' + result.primaryRule.id + ')' : ''}</div>
                <div class="rule-code">${escapeHtml(ruleFormula)}</div>
              </div>
            </div>

            <div class="actions-row">
              ${actionsHtml}
              <button class="btn btn-secondary btn-sm wm-toggle-btn" type="button">Ver Memoria de Trabajo</button>
            </div>
            <pre class="wm-details hidden">${escapeHtml(JSON.stringify(wmDisplay, null, 2))}</pre>`
      }
      ${followUpsHtml}
    `;

    const wmBtn = aiCard.querySelector('.wm-toggle-btn');
    const wmPre = aiCard.querySelector('.wm-details');
    if (wmBtn && wmPre) {
      wmBtn.addEventListener('click', () => wmPre.classList.toggle('hidden'));
    }

    aiCard.querySelectorAll('.followup-btn').forEach((fBtn) => {
      fBtn.addEventListener('click', () => handleAnalyze(fBtn.dataset.followup));
    });

    aiCard.querySelectorAll('.action-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        btn.disabled = true;
        btn.textContent = `${btn.textContent} (Aplicado)`;
        state.neutralized += 1;
        if (state.critical > 0) state.critical -= 1;
        state.vulnerabilityPct = Math.max(14, state.vulnerabilityPct - 10);
        if (state.critical === 0) {
          state.nodes.forEach((n) => {
            if (n.ip === state.attackedIp) n.status = 'MITIGADO';
          });
          state.incidentHistory.forEach((inc) => {
            if (inc.host === state.attackedIp) inc.status = 'MITIGADO';
          });
        }
        renderMetrics();
        renderTopology();
        showToast(`Mitigación ejecutada: ${btn.textContent}`);
      });
    });

    wrapper.appendChild(userBanner);
    wrapper.appendChild(aiCard);
    els.consoleFeed.prepend(wrapper);
    els.consoleFeed.scrollTop = 0;
  }

  function handleAnalyze(inputText) {
    const trimmed = inputText.trim();
    if (!trimmed) return;

    const result = Engine.runForwardChaining(trimmed, state.rules, state.thresholds, {
      critical: state.critical,
      neutralized: state.neutralized,
      warnings: state.warnings,
      vulnerabilityPct: state.vulnerabilityPct,
      attackedIp: state.attackedIp
    });
    state.lastTraces.push({ timestamp: nowTime(), input: trimmed, result });

    state.eventsAnalyzed += Math.floor(Math.random() * 140) + 25;
    state.rawLogs.unshift(`[${nowTime()}] EVENT: ${trimmed}`);

    if (result.firedRules.length > 0) {
      result.firedRules.forEach((fr) => {
        const target = state.rules.find((r) => r.id === fr.id);
        if (target) target.status = 'DISPARADA';
      });
      if (result.workingMemory.targetIp) {
        state.attackedIp = result.workingMemory.targetIp;
        state.nodes.forEach((n) => {
          if (n.ip === state.attackedIp) n.status = 'ALERTA';
        });
      }
      if (result.primaryRule && result.primaryRule.severity === 'CRÍTICA') {
        state.critical += 1;
        state.vulnerabilityPct = Math.min(92, state.vulnerabilityPct + 8);
      } else {
        state.warnings += 1;
      }
      state.incidentHistory.unshift({
        id: `INC-${Math.floor(1000 + Math.random() * 9000)}`,
        time: nowTime(),
        ruleId: result.primaryRule.id,
        title: result.diagnosis,
        host: result.workingMemory.targetIp || result.workingMemory.sourceIp || 'Red Interna',
        cf: `${result.certaintyFactorPct}%`,
        status: 'ACTIVO'
      });
    }

    renderDiagnosisEntry(trimmed, result);
    renderMetrics();
    renderTopology();
  }

  function switchView(viewName) {
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.main-content > section').forEach((sec) => {
      sec.classList.toggle('hidden', sec.id !== `view-${viewName}`);
    });

    if (viewName === 'rules') renderRulesView();
    if (viewName === 'hybrid') updateMlpPreview();
    if (viewName === 'monitoring') {
      renderTrafficChart();
      renderNodesView();
      renderThreatsView();
      renderTelemetryView();
    }
  }

  function renderRulesView() {
    els.rulesTableWrap.innerHTML = `
      <table class="rules-table">
        <thead>
          <tr>
            <th>ID</th>
            <th>Regla / Categoría</th>
            <th>Expresión Lógica (SI ... ENTONCES)</th>
            <th>FC</th>
            <th>Estado</th>
            <th>Activa</th>
          </tr>
        </thead>
        <tbody>
          ${state.rules
            .map(
              (r) => `
            <tr>
              <td class="text-cyan"><strong>${r.id}</strong></td>
              <td><strong>${escapeHtml(r.name)}</strong><br/><span style="font-size:11px;color:#71717a;">${escapeHtml(r.category)}</span></td>
              <td class="rule-code">${escapeHtml(r.ruleFormula)}</td>
              <td>${Math.round(r.cf * 100)}%</td>
              <td><span class="status-tag ${r.status === 'DISPARADA' ? 'tag-fired' : 'tag-watching'}">${r.status}</span></td>
              <td><input type="checkbox" class="rule-toggle" data-id="${r.id}" ${r.enabled ? 'checked' : ''} /></td>
            </tr>`
            )
            .join('')}
        </tbody>
      </table>
    `;

    els.rulesTableWrap.querySelectorAll('.rule-toggle').forEach((cb) => {
      cb.addEventListener('change', (e) => {
        const rule = state.rules.find((r) => r.id === e.target.dataset.id);
        if (rule) {
          rule.enabled = e.target.checked;
          renderMetrics();
          showToast(`Regla ${rule.id} ${rule.enabled ? 'activada' : 'desactivada'}.`);
        }
      });
    });
  }

  function renderThreatsView() {
    els.threatsList.innerHTML = state.incidentHistory
      .map(
        (inc) => `
      <div class="card" style="padding:12px 14px;">
        <div class="card-head" style="margin-bottom:6px;">
          <strong>${inc.id} · Regla ${inc.ruleId}</strong>
          <span class="tag-pill">Certeza ${inc.cf}</span>
        </div>
        <p style="margin-bottom:4px;font-weight:600;font-size:13px;">${escapeHtml(inc.title)}</p>
        <span style="font-size:11.5px;color:#71717a;">Host: ${escapeHtml(inc.host)} · Hora: ${inc.time} · Estado: ${inc.status}</span>
      </div>`
      )
      .join('');
  }

  function renderTelemetryView() {
    els.telemetryBox.innerHTML = state.rawLogs.map((l) => `<div>${escapeHtml(l)}</div>`).join('');
  }

  function renderNodesView() {
    els.nodesGrid.innerHTML = state.nodes
      .map(
        (n) => `
      <div class="card" style="padding:14px;">
        <div class="card-head" style="margin-bottom:6px;">
          <strong>${escapeHtml(n.name)}</strong>
          <span class="${n.status === 'ONLINE' || n.status === 'MITIGADO' ? 'text-green' : 'text-amber'}" style="font-size:11.5px;font-weight:700;">${n.status}</span>
        </div>
        <div style="font-size:11.5px;color:#71717a;margin-bottom:8px;">IP: ${n.ip} · Latencia: ${n.latency}</div>
        <div class="vb-label"><span>Uso de CPU</span><span>${n.cpu}%</span></div>
        <div class="vb-track"><div class="vb-fill ${n.cpu > 75 ? 'bg-red' : 'bg-blue'}" style="width:${n.cpu}%"></div></div>
      </div>`
      )
      .join('');
  }

  function updateMlpPreview() {
    if (!AIModules) return;
    const fails = Number(document.getElementById('mlpFails').value);
    const rps = Number(document.getElementById('mlpRps').value);
    const ports = Number(document.getElementById('mlpPorts').value);
    const payload = document.getElementById('mlpPayload').checked;

    document.getElementById('mlpValFails').textContent = fails;
    document.getElementById('mlpValRps').textContent = rps;
    document.getElementById('mlpValPorts').textContent = ports;

    const pred = AIModules.predictNeuralAnomaly({
      failedAttempts: fails,
      reqPerSec: rps,
      distinctPortsCount: ports,
      hasPortScan: ports >= 4,
      hasSqlInjection: payload
    });

    const colorClass =
      pred.scorePct >= 75 ? 'text-red' : pred.scorePct >= 45 ? 'text-amber' : 'text-green';

    document.getElementById('mlpOutput').innerHTML = `
      <div><strong>Vector [x1..x4]:</strong> [${pred.inputVector.join(', ')}]</div>
      <div><strong>Capa Oculta ReLU:</strong> [${pred.hiddenActivations.join(', ')}]</div>
      <div style="margin-top:4px;"><strong>Salida Sigmoide:</strong>
        <span class="${colorClass}" style="font-size:14px;font-weight:700;"> ${pred.scorePct}% (${pred.label})</span>
      </div>
    `;

    const svg = document.getElementById('neuralNetworkSvg');
    if (svg) {
      const inY = [24, 58, 92, 126];
      const hidY = [24, 58, 92, 126];
      const outY = 75;
      const inLabels = ['SSH', 'RPS', 'Ports', 'SQL/C2'];

      let lines = '';
      inY.forEach((y1, i) => {
        hidY.forEach((y2, j) => {
          const active = pred.inputVector[i] > 0.2 && pred.hiddenActivations[j] > 0.1;
          lines += `<line x1="65" y1="${y1}" x2="180" y2="${y2}" stroke="${active ? '#3b82f6' : '#27272a'}" stroke-width="${active ? 1.8 : 1}" />`;
        });
      });
      hidY.forEach((y1, j) => {
        const active = pred.hiddenActivations[j] > 0.2;
        lines += `<line x1="180" y1="${y1}" x2="295" y2="${outY}" stroke="${active ? '#f59e0b' : '#27272a'}" stroke-width="${active ? 2 : 1}" />`;
      });

      const inNodes = inY
        .map(
          (y, i) => `
          <circle cx="65" cy="${y}" r="11" fill="#111114" stroke="${pred.inputVector[i] > 0.2 ? '#3b82f6' : '#3f3f46'}" stroke-width="1.8" />
          <text x="12" y="${y + 4}" fill="#a1a1aa" font-size="10" font-family="monospace">${inLabels[i]}</text>
          <text x="65" y="${y + 3}" text-anchor="middle" fill="#f4f4f5" font-size="8.5" font-family="monospace">${pred.inputVector[i]}</text>`
        )
        .join('');

      const hidNodes = hidY
        .map(
          (y, j) => `
          <circle cx="180" cy="${y}" r="11" fill="#18181b" stroke="${pred.hiddenActivations[j] > 0.2 ? '#f59e0b' : '#3f3f46'}" stroke-width="1.8" />
          <text x="180" y="${y + 3}" text-anchor="middle" fill="#f4f4f5" font-size="8.5" font-family="monospace">${pred.hiddenActivations[j]}</text>`
        )
        .join('');

      const outColor = pred.scorePct >= 75 ? '#ef4444' : pred.scorePct >= 45 ? '#f59e0b' : '#10b981';
      const outNode = `
        <circle cx="295" cy="${outY}" r="16" fill="#111114" stroke="${outColor}" stroke-width="2.5" />
        <text x="295" y="${outY + 3}" text-anchor="middle" fill="${outColor}" font-size="9.5" font-weight="bold" font-family="monospace">${pred.scorePct}%</text>
        <text x="320" y="${outY + 3}" fill="#a1a1aa" font-size="9.5" font-family="monospace">OUT</text>
      `;

      svg.innerHTML = lines + inNodes + hidNodes + outNode;
    }
  }

  // EVENT LISTENERS
  document.addEventListener('click', (e) => {
    const target = e.target.closest('.btn, .nav-item, .preset-btn, .mini-pill, .followup-btn, .toggle-pill');
    if (target && !target.disabled) {
      target.classList.add('clicked-flash');
      setTimeout(() => target.classList.remove('clicked-flash'), 220);
    }
  });

  els.sidebarNav.addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-item');
    if (btn) switchView(btn.dataset.view);
  });

  els.consoleForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const val = els.consoleInput.value;
    els.consoleInput.value = '';
    handleAnalyze(val);
  });

  els.consoleInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      els.consoleForm.requestSubmit();
    }
  });

  document.querySelectorAll('.qs-chip').forEach((chip) => {
    chip.addEventListener('click', () => handleAnalyze(chip.dataset.query));
  });

  els.logFileInput.addEventListener('change', (e) => {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (ev) => {
      const content = String(ev.target.result || '').slice(0, 3000);
      handleAnalyze(`Archivo de log cargado (${file.name}):\n${content}`);
      showToast(`Log "${file.name}" analizado.`);
    };
    reader.readAsText(file);
    e.target.value = '';
  });

  els.btnToggleDebug.addEventListener('click', () => {
    state.debugMode = !state.debugMode;
    els.btnToggleDebug.textContent = `Traza: ${state.debugMode ? 'ON' : 'OFF'}`;
  });

  els.btnClearConsole.addEventListener('click', () => {
    els.consoleFeed.innerHTML = '';
    showToast('Resultados limpiados.');
  });

  els.btnExportTrace.addEventListener('click', () => {
    const blob = new Blob([JSON.stringify(state.lastTraces, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cyber-defense-trace.json';
    a.click();
    URL.revokeObjectURL(url);
  });

  els.btnUpdateHeuristics.addEventListener('click', () => {
    showToast('Base de Heurísticas v4.2 sincronizada.');
  });

  els.btnAboutModal.addEventListener('click', () => els.aboutModal.classList.remove('hidden'));
  els.btnCloseModal.addEventListener('click', () => els.aboutModal.classList.add('hidden'));
  els.aboutModal.addEventListener('click', (e) => {
    if (e.target === els.aboutModal) els.aboutModal.classList.add('hidden');
  });

  if (els.btnResetDemo) {
    els.btnResetDemo.addEventListener('click', () => {
      state.rules = Engine.DEFAULT_RULES.map((r) => ({ ...r }));
      state.thresholds = { ...Engine.DEFAULT_THRESHOLDS };
      state.eventsAnalyzed = 148200;
      state.neutralized = 34;
      state.warnings = 4;
      state.critical = 0;
      state.vulnerabilityPct = 34;
      state.attackedIp = '192.168.1.15';
      state.incidentHistory = [];
      state.lastTraces = [];
      state.nodes.forEach((n) => {
        n.status = n.ip === '192.168.1.15' ? 'ALERTA' : 'ONLINE';
      });
      els.consoleFeed.innerHTML = '';
      switchView('inference');
      handleAnalyze(
        'El servidor 192.168.1.15 está registrando múltiples intentos de acceso denegados en el puerto 22 (45 conexiones fallidas/min).'
      );
      showToast('Demo reiniciada al estado inicial.');
    });
  }

  const SIMULATED_ATTACKS = [
    'Alerta IDS: 52 intentos fallidos SSH en puerto 22 hacia 192.168.1.15 desde 45.155.205.9.',
    'Tráfico anómalo DDoS: ráfaga de 64 req/s desde subred CIDR 103.42.11.0/24 saturando 10.0.0.12.',
    'WAF Bloqueo: payload UNION SELECT y OR 1=1 detectado en puerto 443 hacia 10.0.0.12.',
    'Sensor Zeek: escaneo de puertos nmap detectado y luego 28 intentos fallidos SSH puerto 22 hacia 192.168.1.15.',
    'Alerta EDR: posible beaconing C2 y exfiltración de datos detectada en nodo 10.0.0.45.'
  ];
  let simIndex = 0;

  const btnSimulate = document.getElementById('btnSimulateAttack');
  if (btnSimulate) {
    btnSimulate.addEventListener('click', () => {
      switchView('inference');
      const scenario = SIMULATED_ATTACKS[simIndex % SIMULATED_ATTACKS.length];
      simIndex += 1;
      state.trafficSeries.shift();
      state.trafficSeries.push(Number((1.75 + Math.random() * 0.45).toFixed(2)));
      handleAnalyze(scenario);
      showToast('Incidente simulado en tiempo real.');
    });
  }

  const ruleBuilderForm = document.getElementById('ruleBuilderForm');
  if (ruleBuilderForm) {
    ruleBuilderForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const name = document.getElementById('rbName').value;
      const keyword = document.getElementById('rbKeyword').value;
      const severity = document.getElementById('rbSeverity').value;
      const cf = document.getElementById('rbCf').value;
      const newRule = Engine.createCustomRule({ name, keyword, severity, cf });
      state.rules.unshift(newRule);
      ruleBuilderForm.reset();
      document.getElementById('rbCf').value = '0.90';
      renderRulesView();
      renderMetrics();
      showToast(`Regla ${newRule.id} creada y activada.`);
    });
  }

  ['mlpFails', 'mlpRps', 'mlpPorts', 'mlpPayload'].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener('input', updateMlpPreview);
  });

  const btnRunGA = document.getElementById('btnRunGA');
  const btnApplyGA = document.getElementById('btnApplyGAThresholds');
  if (btnRunGA && AIModules) {
    btnRunGA.addEventListener('click', () => {
      const ga = AIModules.runGeneticOptimization({ populationSize: 24, generations: 25 });
      state.pendingGAThresholds = ga.bestThresholds;

      document.getElementById('gaResults').innerHTML = `
        <div><strong>Evolución completada (25 generaciones)</strong> — Fitness: <span class="text-green">${(ga.bestFitness * 100).toFixed(1)}%</span></div>
        <div style="margin-top:6px;">
          sshMaxFailures: ${ga.bestThresholds.sshMaxFailures} intentos/min ·
          ddosMaxRps: ${ga.bestThresholds.ddosMaxRps} req/s ·
          scanMinPorts: ${ga.bestThresholds.scanMinPorts} puertos
        </div>
      `;

      const chart = document.getElementById('gaFitnessChart');
      const w = 360;
      const h = 120;
      const pts = ga.history
        .map((item, idx) => {
          const x = ((idx / (ga.history.length - 1)) * (w - 20) + 10).toFixed(1);
          const y = (h - 16 - item.bestFitness * (h - 32)).toFixed(1);
          return `${x},${y}`;
        })
        .join(' ');
      const avgPts = ga.history
        .map((item, idx) => {
          const x = ((idx / (ga.history.length - 1)) * (w - 20) + 10).toFixed(1);
          const y = (h - 16 - item.avgFitness * (h - 32)).toFixed(1);
          return `${x},${y}`;
        })
        .join(' ');

      chart.innerHTML = `
        <polyline points="${avgPts}" fill="none" stroke="#52525b" stroke-width="1.5" stroke-dasharray="4 3" />
        <polyline points="${pts}" fill="none" stroke="#10b981" stroke-width="2.2" />
        <text x="12" y="18" fill="#10b981" font-size="10" font-family="monospace">Mejor Fitness (verde) vs Promedio (gris)</text>
      `;

      btnApplyGA.classList.remove('hidden');
      showToast('Algoritmo Genético completado.');
    });

    btnApplyGA.addEventListener('click', () => {
      if (!state.pendingGAThresholds) return;
      state.thresholds = { ...state.pendingGAThresholds };
      renderMetrics();
      showToast(`Umbrales aplicados: SSH >= ${state.thresholds.sshMaxFailures}, DDoS > ${state.thresholds.ddosMaxRps} rps.`);
    });
  }

  function init() {
    renderMetrics();
    renderTopology();
    renderTrafficChart();

    handleAnalyze(
      'El servidor 192.168.1.15 está registrando múltiples intentos de acceso denegados en el puerto 22 (45 conexiones fallidas/min).'
    );

    setInterval(() => {
      const next = Number((0.9 + Math.random() * 0.95).toFixed(2));
      state.trafficSeries.shift();
      state.trafficSeries.push(next);
      if (!document.getElementById('view-monitoring').classList.contains('hidden')) {
        renderTrafficChart();
      }
    }, 4000);
  }

  init();
})();
