import test from 'node:test';
import assert from 'node:assert/strict';
import engine from './engine.js';

test('Forward chaining detects SSH brute force (R-802)', () => {
  const res = engine.runForwardChaining(
    'El servidor 192.168.1.15 tiene 45 conexiones fallidas/min en puerto 22.'
  );
  assert.equal(res.status, 'THREAT_DETECTED');
  assert.equal(res.primaryRule.id, 'R-802');
  assert.ok(res.certaintyFactorPct >= 95);
});

test('Multi-pass forward chaining triggers R-901 correlation when port scan + SSH brute force occur', () => {
  const res = engine.runForwardChaining(
    'Escaneo de puertos nmap detectado y luego 30 intentos fallidos SSH en puerto 22 hacia 192.168.1.15'
  );
  assert.equal(res.status, 'THREAT_DETECTED');
  const ids = res.firedRules.map((r) => r.id);
  assert.ok(ids.includes('R-330'));
  assert.ok(ids.includes('R-802'));
  assert.ok(ids.includes('R-901'));
  assert.equal(res.primaryRule.id, 'R-901');
});

test('Detects SQL Injection (R-415)', () => {
  const res = engine.runForwardChaining(
    'WAF detecto payload UNION SELECT en puerto 443 hacia 10.0.0.12'
  );
  assert.equal(res.status, 'THREAT_DETECTED');
  assert.equal(res.primaryRule.id, 'R-415');
});

test('MYCIN certainty factor combination formula', () => {
  const combined = engine.combineCertaintyFactors(0.8, 0.5);
  assert.equal(combined, 0.9);
});

import aiModules from './ai_modules.js';

test('Custom rule creation and evaluation', () => {
  const customRule = engine.createCustomRule({
    name: 'Acceso RDP Sospechoso',
    keyword: 'rdp',
    severity: 'ALTA',
    cf: 0.91
  });
  const res = engine.runForwardChaining('Intento de acceso RDP desde IP externa', [
    ...engine.DEFAULT_RULES,
    customRule
  ]);
  assert.equal(res.status, 'THREAT_DETECTED');
  assert.ok(res.firedRules.some((r) => r.id === customRule.id));
});

test('Genetic Algorithm evolves valid thresholds with high fitness', () => {
  const ga = aiModules.runGeneticOptimization({ populationSize: 20, generations: 20 });
  assert.ok(ga.bestFitness >= 0.85);
  assert.equal(ga.history.length, 20);
  assert.ok(ga.bestThresholds.sshMaxFailures >= 3);
  assert.ok(ga.bestThresholds.ddosMaxRps >= 15);
});

test('Neural Network MLP classifies high-risk attack vs normal traffic', () => {
  const attack = aiModules.predictNeuralAnomaly({
    failedAttempts: 45,
    reqPerSec: 50,
    hasPortScan: true,
    hasSqlInjection: true
  });
  const normal = aiModules.predictNeuralAnomaly({
    failedAttempts: 0,
    reqPerSec: 5,
    distinctPortsCount: 1,
    hasSqlInjection: false
  });
  assert.ok(attack.scorePct >= 80);
  assert.ok(normal.scorePct < 45);
});

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

test('Every DOM getElementById in app.js exists in index.html', () => {
  const dir = path.dirname(fileURLToPath(import.meta.url));
  const html = fs.readFileSync(path.join(dir, 'index.html'), 'utf8');
  const appJs = fs.readFileSync(path.join(dir, 'app.js'), 'utf8');
  const ids = [...appJs.matchAll(/getElementById\('([^']+)'\)/g)].map((m) => m[1]);
  assert.ok(ids.length > 20);
  const missing = ids.filter((id) => !html.includes(`id="${id}"`));
  assert.deepEqual(missing, []);
});

test('Sample log files trigger expected expert rules', () => {
  const dir = path.dirname(fileURLToPath(import.meta.url));
  const samples = [
    { file: 'auth_bruteforce.log', expectedRule: 'R-802' },
    { file: 'waf_sqli_attack.csv', expectedRule: 'R-415' },
    { file: 'zeek_multivector_apt.log', expectedRule: 'R-901' },
    { file: 'ddos_flood_snort.txt', expectedRule: 'R-104' }
  ];
  for (const s of samples) {
    const content = fs.readFileSync(path.join(dir, 'sample_logs', s.file), 'utf8');
    const res = engine.runForwardChaining(`Archivo de log cargado (${s.file}):\n${content}`);
    assert.equal(res.status, 'THREAT_DETECTED', `Expected threat for ${s.file}`);
    assert.equal(res.primaryRule.id, s.expectedRule, `Expected ${s.expectedRule} for ${s.file}`);
  }
});

test('Conversational AI Agent answers greetings and network status queries helpfully', () => {
  const helpRes = engine.runForwardChaining('Hola, ¿qué puedes hacer?');
  assert.equal(helpRes.status, 'ASSISTANT_HELP');
  assert.ok(helpRes.assistantMessage.includes('Agente de Defensa'));
  assert.ok(helpRes.followUps.length >= 2);

  const statusRes = engine.runForwardChaining('¿Cuál es el estado de la red?', null, null, {
    critical: 1,
    neutralized: 35,
    vulnerabilityPct: 42,
    attackedIp: '192.168.1.15'
  });
  assert.equal(statusRes.status, 'ASSISTANT_HELP');
  assert.ok(statusRes.assistantMessage.includes('192.168.1.15'));
  assert.ok(statusRes.assistantMessage.includes('42%'));
});
