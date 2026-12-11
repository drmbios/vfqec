'use strict';

(async function loadRealtime() {
  const find = (id) => document.getElementById(id);
  const pc = (v, digits = 2) => `${(v * 100).toFixed(digits)}%`;
  // relative_change is null when the reference arm has no failures.
  const rel = (v) => (v == null ? '—' : `${v > 0 ? '+' : ''}${(v * 100).toFixed(0)}%`);
  const cell = (tr, text) => { const td = document.createElement('td'); td.textContent = text; tr.append(td); };
  const label = {
    heldout_drift: 'Drift, q=0',
    heldout_noisy: 'Static, q=0.02',
    heldout_drift_noisy: 'Drift, q=0.01',
    static_control: 'Static, q=0',
  };

  try {
    const response = await fetch('./s1/summary.json');
    if (!response.ok) throw new Error('S1 data unavailable');
    const study = await response.json();
    if (study.cases !== 80 || study.primary.length !== 3) throw new Error('Incomplete S1 study');
    for (const contrast of study.primary) {
      const key = contrast.id.toLowerCase();
      find(`s1-${key}`).textContent = rel(contrast.relative_change);
      const [wins, , losses] = contrast.wins_ties_losses;
      find(`s1-${key}-note`).textContent = `${pc(contrast.mean_candidate)} vs ${pc(contrast.mean_reference)} final logical error · better in ${wins} of ${wins + losses} held-out cases · ${contrast.superiority_supported ? 'supported at the familywise level' : 'not established'}.`;
    }
    const body = find('s1-contrasts');
    for (const contrast of [...study.primary, ...study.secondary]) {
      const tr = document.createElement('tr');
      if (contrast.role === 'primary') tr.className = 'fourier-row';
      [
        contrast.id,
        label[contrast.group] || contrast.group,
        `${contrast.candidate} ${pc(contrast.mean_candidate)}`,
        `${contrast.reference} ${pc(contrast.mean_reference)}`,
        rel(contrast.relative_change),
        contrast.conclusion,
      ].forEach((v) => cell(tr, v));
      body.append(tr);
    }
    find('realtime-status').hidden = true;
    const verify = await fetch('./s1/cloud-verification.json');
    if (verify.ok) {
      const cloud = await verify.json();
      const jobs = cloud.cases.reduce((n, c) => n + c.remote_jobs, 0);
      if (cloud.all_identical) {
        find('s1-cloud').textContent = `Execution check: ${cloud.cases.length} held-out cases re-run on BlueQubit's CPU simulator (${jobs} jobs, $${Number(cloud.budget.actual_usd).toFixed(2)}) reproduced every local failure count in every round.`;
      }
    }
  } catch (error) {
    find('realtime-status').textContent = 'The S1 summary could not load. The study and raw results remain available below.';
    console.error('S1 data failed validation.');
  }

  try {
    const response = await fetch('./h1/summary.json');
    if (!response.ok) throw new Error('H1 data unavailable');
    const run = await response.json();
    const budget = run.budget;
    const completed = budget.jobs.filter((j) => j.run_status === 'COMPLETED').length;
    find('h1-lead').textContent = `A 3-qubit repetition memory on BlueQubit's quantum device: ${completed} jobs completed for $${Number(budget.actual_usd).toFixed(2)}, then the account balance ran out (the refused job was never charged).`;
    const learned = run.calibration.theta_refit_correct_parsing.map((v) => v.toFixed(2)).join(', ');
    const field = run.field_rad_evaluation_only.map((v) => v.toFixed(2)).join(', ');
    find('h1-calibration').textContent = `Syndrome-only calibration on hardware: learned (${learned}) rad vs injected (${field}) rad. Every sign is correct.`;
    const names = {
      no_field: 'No field',
      standard: 'Field, uncompensated',
      oracle: 'Exact compensation',
      calibrated: 'Calibrated (misparsed θ)',
    };
    const body = find('h1-results');
    for (const key of ['no_field', 'standard', 'oracle', 'calibrated']) {
      const setting = run.settings[key];
      if (!setting) continue;
      const tr = document.createElement('tr');
      if (key === 'calibrated') tr.className = 'muted-row';
      cell(tr, names[key]);
      for (const decoder of ['final_readout', 'spacetime_uniform', 'spacetime_learned']) {
        const d = setting.decoders[decoder];
        cell(tr, `${pc(d.rate, 1)} (${d.failures}/${d.shots})`);
      }
      body.append(tr);
    }
    find('h1-note').textContent = 'Logical failure after 3 rounds, 1,000 shots per setting. Learned decoding helped in two settings, made no difference in one, and was worse in one. The device is very noisy for this 9-qubit circuit, and no unencoded baseline was run.';
  } catch (error) {
    find('h1-note').textContent = 'The H1 summary could not load. The raw counts and report remain available.';
    console.error('H1 data failed validation.');
  }
})();
