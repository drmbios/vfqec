'use strict';

(async function loadPostQuantum() {
  const find = (id) => document.getElementById(id);
  const cell = (tr, text) => { const td = document.createElement('td'); td.textContent = text; tr.append(td); };
  const bytes = (n) => `${Number(n).toLocaleString('en-US')} B`;
  const ms = (v) => (v == null ? '—' : v < 1 ? `${v.toFixed(3)} ms` : v < 100 ? `${v.toFixed(1)} ms` : `${Math.round(v).toLocaleString('en-US')} ms`);
  // Published message-failure probabilities, FIPS 203 Table 1 (log2).
  const fips = { 'ML-KEM-512': -138.8, 'ML-KEM-768': -164.8, 'ML-KEM-1024': -174.8 };

  try {
    const response = await fetch('./q1/summary.json');
    if (!response.ok) throw new Error('Q1 data unavailable');
    const q1 = await response.json();
    if (!Array.isArray(q1.rows) || q1.rows.length !== 7) throw new Error('Incomplete Q1 study');
    let worst = 0;
    const body = find('q1-rows');
    for (const row of q1.rows) {
      const { parameters: p, analytic: a, empirical: e } = row;
      worst = Math.max(worst, Math.abs(a.noise_std - e.noise_std) / e.noise_std);
      const tr = document.createElement('tr');
      if (!row.real) tr.className = 'muted-row';
      cell(tr, p.name);
      cell(tr, `${a.noise_std.toFixed(1)} / ${e.noise_std.toFixed(1)}`);
      cell(tr, `${e.max_abs_noise} (limit ${q1.threshold})`);
      cell(tr, `${e.bit_errors.toLocaleString('en-US')} / ${e.coefficients.toLocaleString('en-US')}`);
      if (row.real) {
        cell(tr, `2^${a.message_failure_log2.toFixed(1)} (FIPS 203: 2^${fips[p.name]})`);
      } else {
        const [lo, hi] = e.message_error_rate_95ci;
        cell(tr, `${a.message_failure_independent.toFixed(3)} vs measured ${(e.message_errors / e.encryptions).toFixed(3)} [${lo.toFixed(3)}, ${hi.toFixed(3)}]`);
      }
      body.append(tr);
    }
    const mlkem768 = q1.rows.find((r) => r.parameters.name === 'ML-KEM-768');
    find('q1-metric').textContent = `2^${mlkem768.analytic.message_failure_log2.toFixed(1)}`;
    find('q1-metric-note').textContent = `Modeled ML-KEM-768 decryption-failure rate; FIPS 203 publishes 2^${fips['ML-KEM-768']}. The model's noise spread matches measurement within ${(Math.ceil(worst * 1000) / 10).toFixed(1)}% in all 7 parameter sets.`;
    find('pqc-status').hidden = true;
  } catch (error) {
    find('pqc-status').textContent = 'The Q1 summary could not load. The study and raw data remain available below.';
    console.error('Q1 data failed validation.');
  }

  try {
    const response = await fetch('./q2/summary.json');
    if (!response.ok) throw new Error('Q2 data unavailable');
    const q2 = await response.json();
    if (!Array.isArray(q2.kems) || !Array.isArray(q2.signatures)) throw new Error('Incomplete Q2 study');
    const kems = find('q2-kems');
    for (const k of q2.kems) {
      const tr = document.createElement('tr');
      if (k.family === 'elliptic curve') tr.className = 'muted-row';
      [k.name, k.family, k.impl, bytes(k.public_key), bytes(k.ciphertext), ms(k.encaps_ms), ms(k.decaps_ms)].forEach((v) => cell(tr, v));
      kems.append(tr);
    }
    const sigs = find('q2-signatures');
    for (const s of q2.signatures) {
      const tr = document.createElement('tr');
      if (['elliptic curve', 'factoring'].includes(s.family)) tr.className = 'muted-row';
      [s.name, s.family, s.impl, bytes(s.public_key), bytes(s.signature), ms(s.sign_ms), ms(s.verify_ms)].forEach((v) => cell(tr, v));
      sigs.append(tr);
    }
    const byName = Object.fromEntries(q2.kems.map((k) => [k.name, k]));
    const extra = byName['X-Wing'].public_key - byName['ML-KEM-768'].public_key;
    find('q2-metric').textContent = `+${extra} B`;
    find('q2-metric-note').textContent = `X-Wing (X25519 + ML-KEM-768) costs only ${extra} bytes more than ML-KEM-768 alone, and stays secure if either half holds.`;
    const conservative = byName['ML-KEM-1024+FrodoKEM-976'];
    find('q2-frodo').textContent = bytes(conservative.public_key);
    find('q2-frodo-note').textContent = `Public key of ML-KEM-1024 + FrodoKEM-976, about ${(conservative.public_key / byName['ML-KEM-1024'].public_key).toFixed(0)}× ML-KEM-1024: the price of not relying on structured lattices.`;
    const families = find('q2-families');
    for (const [family, status] of Object.entries(q2.families)) {
      const tr = document.createElement('tr');
      cell(tr, family);
      cell(tr, status);
      families.append(tr);
    }
    find('q2-env').textContent = `Medians of ${q2.repeats} runs on one machine (${q2.environment.openssl}, Python ${q2.environment.python}). Compare rows, not absolute times. Rows marked reference are VFQEC's readable pure-Python code; grey rows are the classical algorithms being replaced.`;
  } catch (error) {
    find('q2-env').textContent = 'The Q2 summary could not load. The study and raw data remain available below.';
    console.error('Q2 data failed validation.');
  }
})();
