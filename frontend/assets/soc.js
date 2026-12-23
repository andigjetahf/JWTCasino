'use strict';

(function () {
  let allLogs = [];

  function decodeBase64Url(segment) {
    const normalized = String(segment || '').replace(/-/g, '+').replace(/_/g, '/');
    const pad = normalized.length % 4;
    const padded = pad ? normalized + '='.repeat(4 - pad) : normalized;
    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes));
  }

  function decodeJwtString(token) {
    try {
      const parts = String(token || '').split('.');
      if (parts.length < 2) {
        return { error: 'Invalid JWT structure' };
      }
      return {
        header: decodeBase64Url(parts[0]),
        payload: decodeBase64Url(parts[1]),
        hasSignatureSegment: Boolean(parts[2] && parts[2].length > 0),
      };
    } catch {
      return { error: 'Failed to decode JWT segments' };
    }
  }

  async function fetchJson(url, options) {
    const response = await fetch(url, options);
    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }
    return { response, data };
  }

  function renderLogsTable(rows) {
    const tbody = document.getElementById('logs-table-body');
    tbody.innerHTML = '';
    document.getElementById('logs-count').textContent = 'Showing ' + rows.length + ' events';

    for (const row of rows) {
      const tr = document.createElement('tr');
      const cells = [row.id, row.ts, row.ip, row.method, row.path, row.status, row.token_snippet || '-'];
      cells.forEach((val, idx) => {
        const td = document.createElement('td');
        if (idx === 5) {
          const badge = document.createElement('span');
          const statusNum = Number(val);
          badge.className =
            'badge ' + (statusNum >= 400 ? 'badge-danger' : statusNum === 200 ? 'badge-emerald' : 'badge-blue');
          badge.textContent = String(val);
          td.appendChild(badge);
        } else {
          if (idx === 2 || idx === 4 || idx === 6) td.className = 'mono';
          td.textContent = String(val);
        }
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    }
  }

  function setupTabs() {
    const buttons = document.querySelectorAll('.soc-tab-btn');
    const panels = document.querySelectorAll('.soc-panel');

    buttons.forEach((btn) => {
      btn.addEventListener('click', () => {
        const target = btn.getAttribute('data-panel');
        buttons.forEach((b) => b.classList.remove('active-blue'));
        btn.classList.add('active-blue');
        panels.forEach((p) => {
          p.classList.toggle('hidden', p.id !== target);
        });
      });
    });
  }

  async function loadSocData() {
    const statusMsg = document.getElementById('soc-global-alert');

    const [logsRes, capRes, codeRes, dbRes] = await Promise.all([
      fetchJson('/soc/logs'),
      fetchJson('/soc/captures'),
      fetchJson('/soc/code-audit'),
      fetchJson('/soc/db-audit'),
    ]);

    if (!logsRes.response.ok || !logsRes.data || !capRes.data || !codeRes.data || !dbRes.data) {
      statusMsg.className = 'alert alert-error';
      statusMsg.textContent = (logsRes.data && logsRes.data.error) || 'SOC endpoints unavailable in current mode.';
      return;
    }

    allLogs = logsRes.data.logs || [];
    renderLogsTable(allLogs);

    const searchInput = document.getElementById('log-search');
    const statusFilter = document.getElementById('log-status-filter');
    function applyLogFilters() {
      const q = searchInput.value.trim().toLowerCase();
      const st = statusFilter.value;
      const filtered = allLogs.filter((row) => {
        if (st !== 'ALL' && String(row.status) !== st) return false;
        if (!q) return true;
        return (
          String(row.ip).toLowerCase().includes(q) ||
          String(row.path).toLowerCase().includes(q) ||
          String(row.token_snippet || '').toLowerCase().includes(q)
        );
      });
      renderLogsTable(filtered);
    }
    searchInput.addEventListener('input', applyLogFilters);
    statusFilter.addEventListener('change', applyLogFilters);

    const capturesWrap = document.getElementById('captures-list');
    const inspectorPre = document.getElementById('token-inspector-output');
    capturesWrap.innerHTML = '';

    for (const cap of capRes.data.captures || []) {
      const box = document.createElement('div');
      box.className = 'card';
      box.style.marginBottom = '12px';

      const head = document.createElement('div');
      head.style.display = 'flex';
      head.style.justifyContent = 'space-between';
      head.style.alignItems = 'center';
      head.style.gap = '10px';
      head.style.flexWrap = 'wrap';

      const title = document.createElement('strong');
      title.textContent = cap.label + ' — Source IP: ' + cap.source_ip;
      head.appendChild(title);

      const inspectBtn = document.createElement('button');
      inspectBtn.type = 'button';
      inspectBtn.className = 'btn btn-blue btn-sm';
      inspectBtn.textContent = 'Decode JWT';
      inspectBtn.addEventListener('click', () => {
        inspectorPre.textContent = JSON.stringify(decodeJwtString(cap.token_value), null, 2);
      });
      head.appendChild(inspectBtn);
      box.appendChild(head);

      const note = document.createElement('div');
      note.className = 'muted';
      note.style.margin = '6px 0';
      note.textContent = cap.note;
      box.appendChild(note);

      const tok = document.createElement('div');
      tok.className = 'mono muted';
      tok.style.fontSize = '0.78rem';
      tok.textContent = cap.token_value;
      box.appendChild(tok);

      capturesWrap.appendChild(box);
    }

    const codeWrap = document.getElementById('code-audit-list');
    codeWrap.innerHTML = '';
    for (const f of codeRes.data.files || []) {
      const card = document.createElement('div');
      card.className = 'card';
      card.style.marginBottom = '12px';

      const h3 = document.createElement('h3');
      h3.textContent = f.path;
      card.appendChild(h3);

      const p = document.createElement('p');
      p.className = 'muted';
      p.textContent = f.summary;
      card.appendChild(p);

      const pre = document.createElement('pre');
      pre.className = 'code-block';
      pre.textContent = f.content;
      card.appendChild(pre);

      codeWrap.appendChild(card);
    }

    const flawSelect = document.getElementById('evidence-flaw');
    flawSelect.innerHTML = '';
    const defaultOpt = document.createElement('option');
    defaultOpt.value = '';
    defaultOpt.textContent = '-- Select primary code weakness --';
    flawSelect.appendChild(defaultOpt);
    for (const opt of codeRes.data.flawOptions || []) {
      const option = document.createElement('option');
      option.value = opt.id;
      option.textContent = opt.label;
      flawSelect.appendChild(option);
    }

    const dbUsersBody = document.getElementById('db-users-body');
    dbUsersBody.innerHTML = '';
    for (const u of dbRes.data.users || []) {
      const tr = document.createElement('tr');
      [u.id, u.username, u.role, '$' + u.balance, u.tier].forEach((val) => {
        const td = document.createElement('td');
        td.textContent = String(val);
        tr.appendChild(td);
      });
      dbUsersBody.appendChild(tr);
    }

    const dbAuditBody = document.getElementById('db-audit-body');
    dbAuditBody.innerHTML = '';
    for (const ev of dbRes.data.auditEvents || []) {
      const tr = document.createElement('tr');
      [ev.ts, ev.actor_username, ev.event_type, ev.claimed_role, ev.db_role, ev.outcome].forEach((val) => {
        const td = document.createElement('td');
        td.textContent = String(val);
        tr.appendChild(td);
      });
      dbAuditBody.appendChild(tr);
    }
  }

  function setupVerifyForm() {
    const form = document.getElementById('soc-verify-form');
    const resultDiv = document.getElementById('verify-results');

    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const payload = {
        evidence: {
          sourceIp: document.getElementById('evidence-ip').value.trim(),
          traceId: document.getElementById('evidence-trace').value.trim(),
          flawId: document.getElementById('evidence-flaw').value,
          accountUsername: document.getElementById('evidence-username').value.trim(),
        },
        patch: {
          verifySignature: document.getElementById('patch-verify-sig').checked,
          allowedAlgorithm: document.getElementById('patch-alg').value,
          requireExp: document.getElementById('patch-exp').checked,
          checkDbRole: document.getElementById('patch-db-role').checked,
        },
      };

      const { response, data } = await fetchJson('/soc/verify-incident', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      resultDiv.innerHTML = '';
      if (!response.ok || !data) {
        const errAlert = document.createElement('div');
        errAlert.className = 'alert alert-error';
        errAlert.textContent =
          (data && data.error) || 'Failed to verify incident (HTTP ' + response.status + '). Refresh the page.';
        resultDiv.appendChild(errAlert);
        return;
      }
      const alert = document.createElement('div');
      alert.className = 'alert ' + (data.passed ? 'alert-success' : 'alert-error');
      alert.textContent = data.message || 'Verification completed.';
      resultDiv.appendChild(alert);

      if (data.flag) {
        const flagBox = document.createElement('div');
        flagBox.className = 'flag-box';
        flagBox.style.marginBottom = '14px';
        flagBox.textContent = data.flag;
        resultDiv.appendChild(flagBox);
      }

      if (data.evidenceChecks) {
        const evTitle = document.createElement('h4');
        evTitle.textContent = 'Evidence Checks';
        resultDiv.appendChild(evTitle);

        const list = document.createElement('ul');
        Object.entries(data.evidenceChecks).forEach(([k, ok]) => {
          const li = document.createElement('li');
          li.textContent = k + ': ' + (ok ? 'MATCHED' : 'MISMATCH');
          li.style.color = ok ? '#10b981' : '#f43f5e';
          list.appendChild(li);
        });
        resultDiv.appendChild(list);
      }

      if (data.replayTests) {
        const repTitle = document.createElement('h4');
        repTitle.textContent = 'Automated Security Replay Tests';
        resultDiv.appendChild(repTitle);

        const repList = document.createElement('ul');
        for (const t of data.replayTests) {
          const li = document.createElement('li');
          li.textContent =
            t.name +
            ' — expected HTTP ' +
            t.expectedStatus +
            ', got HTTP ' +
            t.actualStatus +
            ' (' +
            (t.passed ? 'PASS' : 'FAIL') +
            ')';
          li.style.color = t.passed ? '#10b981' : '#f43f5e';
          repList.appendChild(li);
        }
        resultDiv.appendChild(repList);
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    setupTabs();
    loadSocData();
    setupVerifyForm();
  });
})();
