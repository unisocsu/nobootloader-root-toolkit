'use strict';

/* בדיקות יחידה למנוע ההתאמה (docs/finder-engine.js + docs/finder-data.js) */
const assert = require('assert');
const path = require('path');

const DATA = require(path.resolve(__dirname, '../../../docs/finder-data.js'));
const ENGINE = require(path.resolve(__dirname, '../../../docs/finder-engine.js'));

let passed = 0;

function test(name, fn) {
  fn();
  passed += 1;
}

function statusOf(ev, id) {
  const found = ev.exploits.find((item) => item.meta.id === id);
  assert.ok(found, `missing exploit ${id}`);
  return found;
}

test('dataset integrity: every exploit has a matcher and valid channel', () => {
  assert.strictEqual(DATA.EXPLOITS.length, 15);
  assert.strictEqual(DATA.PORTS.length, 72);
  assert.strictEqual(ENGINE.RESEARCH.length, 10);
  for (const exploit of DATA.EXPLOITS) {
    assert.ok(ENGINE.MATCHERS[exploit.id], `missing matcher for ${exploit.id}`);
    assert.ok(DATA.CHANNEL[exploit.channel], `invalid channel for ${exploit.id}`);
  }
  for (const port of DATA.PORTS) {
    assert.ok(DATA.CHANNEL[port.channel], `invalid channel for port ${port.name}`);
  }
});

test('parseKernel extracts major, minor, patch, rc, and androidHint', () => {
  const k1 = ENGINE.parseKernel('6.12.69-android16-6-g43b5ab7e247d-4k');
  assert.strictEqual(k1.ver, '6.12.69');
  assert.strictEqual(k1.branch, '6.12');
  assert.strictEqual(k1.rc, null);
  assert.strictEqual(k1.androidHint, 16);

  const k2 = ENGINE.parseKernel('7.2-rc3');
  assert.strictEqual(k2.ver, '7.2.0');
  assert.strictEqual(k2.branch, '7.2');
  assert.strictEqual(k2.rc, 3);

  assert.strictEqual(ENGINE.parseKernel('not-a-kernel'), null);
  assert.strictEqual(ENGINE.parseKernel(''), null);
});

test('version comparisons handle rc vs release properly', () => {
  const rc2 = ENGINE.parseKernel('7.2-rc2');
  const rc3 = ENGINE.parseKernel('7.2-rc3');
  const rel = ENGINE.parseKernel('7.2.0');
  assert.strictEqual(ENGINE.verLt(rc2, '7.2-rc3'), true);
  assert.strictEqual(ENGINE.verGte(rc3, '7.2-rc3'), true);
  assert.strictEqual(ENGINE.verGte(rel, '7.2-rc3'), true);
});

test('DeepPipe is likely on unpatched 5.8-5.16, patched on fixes, na outside', () => {
  const vuln = ENGINE.evaluate({ kernelRaw: '5.10.43-0-virt' });
  assert.strictEqual(vuln.exploits[0].meta.id, 'deeppipe');
  assert.strictEqual(statusOf(vuln, 'deeppipe').status, 'likely');

  const fixed = ENGINE.evaluate({ kernelRaw: '5.10.102' });
  assert.strictEqual(statusOf(fixed, 'deeppipe').status, 'patched');

  const fixedSpl = ENGINE.evaluate({ kernelRaw: '5.10.43', splRaw: '2022-04-05' });
  assert.strictEqual(statusOf(fixedSpl, 'deeppipe').status, 'patched');

  const old = ENGINE.evaluate({ kernelRaw: '4.19.152' });
  assert.strictEqual(statusOf(old, 'deeppipe').status, 'na');

  const newer = ENGINE.evaluate({ kernelRaw: '6.1.99' });
  assert.strictEqual(statusOf(newer, 'deeppipe').status, 'na');
});

test('GhostLock checks documented fixes and out-of-range kernels', () => {
  assert.strictEqual(statusOf(ENGINE.evaluate({ kernelRaw: '6.12.85' }), 'cve-2026-43499-ghostlock').status, 'likely');
  assert.strictEqual(statusOf(ENGINE.evaluate({ kernelRaw: '6.12.86' }), 'cve-2026-43499-ghostlock').status, 'patched');
  assert.strictEqual(statusOf(ENGINE.evaluate({ kernelRaw: '7.1.0' }), 'cve-2026-43499-ghostlock').status, 'patched');
  assert.strictEqual(statusOf(ENGINE.evaluate({ kernelRaw: '2.6.38' }), 'cve-2026-43499-ghostlock').status, 'na');
  assert.strictEqual(statusOf(ENGINE.evaluate({ kernelRaw: '4.14.113' }), 'cve-2026-43499-ghostlock').status, 'unknown');
});

test('CVE-2026-64560 marks 7.2-rc3 and 7.3.0 as patched, <5.7 as na', () => {
  assert.strictEqual(statusOf(ENGINE.evaluate({ kernelRaw: '5.6.19' }), 'cve-2026-64560').status, 'na');
  assert.strictEqual(statusOf(ENGINE.evaluate({ kernelRaw: '7.2-rc2' }), 'cve-2026-64560').status, 'likely');
  assert.strictEqual(statusOf(ENGINE.evaluate({ kernelRaw: '7.2-rc3' }), 'cve-2026-64560').status, 'patched');
  assert.strictEqual(statusOf(ENGINE.evaluate({ kernelRaw: '7.3.0' }), 'cve-2026-64560').status, 'patched');
});

test('TLPE reason has balanced parentheses when SPL is omitted', () => {
  const ev = ENGINE.evaluate({ android: '17' });
  const tlpe = ev.research.find((item) => item.meta.id === 'tlpe');
  assert.ok(tlpe);
  const openCount = (tlpe.reason.match(/\(/g) || []).length;
  const closeCount = (tlpe.reason.match(/\)/g) || []).length;
  assert.strictEqual(openCount, closeCount);
});

test('Bad Epoll matches 6.19 and marks 7.0.10+ as na', () => {
  const ev619 = ENGINE.evaluate({ kernelRaw: '6.19.1' });
  assert.ok(ev619.research.some((item) => item.meta.id === 'bad-epoll'));

  const ev7010 = ENGINE.evaluate({ kernelRaw: '7.0.10' });
  assert.ok(!ev7010.research.some((item) => item.meta.id === 'bad-epoll'));
});

test('matchHistory does not include Dirty Pipe for Android 6 on kernel 3.14', () => {
  const ev = ENGINE.evaluate({ android: '6', kernelRaw: '3.14.29' });
  assert.ok(!ev.history.some((item) => item.name.includes('Dirty Pipe')));

  const ev12 = ENGINE.evaluate({ android: '12', kernelRaw: '5.10.43' });
  assert.ok(ev12.history.some((item) => item.name.includes('Dirty Pipe')));
});

test('matchPorts prioritizes model match and exact kernel match', () => {
  const ev = ENGINE.evaluate({
    manufacturer: 'xiaomi',
    model: 'Xiaomi 17',
    android: '16',
    kernelRaw: '6.12.69-android16-6-g43b5ab7e247d',
  });
  assert.ok(ev.ports.length > 0);
  assert.strictEqual(ev.ports[0].meta.name, 'Dream-Rainy/CVE-2026-98260');
  assert.ok(ev.ports[0].reasons.includes('לפי דגם'));
  assert.ok(ev.ports[0].reasons.includes('קרנל מדויק 6.12.69'));
});

console.log(`PASS: ${passed} finder engine tests passed`);
