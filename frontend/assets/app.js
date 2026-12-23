'use strict';

(function () {
  const TOKEN_KEY = 'jwt_casino_token';

  function getToken() {
    try {
      return localStorage.getItem(TOKEN_KEY) || '';
    } catch {
      return '';
    }
  }

  function setToken(token) {
    localStorage.setItem(TOKEN_KEY, token);
  }

  function clearToken() {
    localStorage.removeItem(TOKEN_KEY);
  }

  function decodeBase64Url(segment) {
    const normalized = String(segment || '').replace(/-/g, '+').replace(/_/g, '/');
    const pad = normalized.length % 4;
    const padded = pad ? normalized + '='.repeat(4 - pad) : normalized;
    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes));
  }

  function parseJwt(token) {
    try {
      const parts = String(token || '').split('.');
      if (parts.length < 2) return null;
      return {
        header: decodeBase64Url(parts[0]),
        payload: decodeBase64Url(parts[1]),
      };
    } catch {
      return null;
    }
  }

  async function apiFetch(url, options) {
    const opts = options ? { ...options } : {};
    const headers = { ...(opts.headers || {}) };
    const token = getToken();
    if (token && !headers.Authorization) {
      headers.Authorization = 'Bearer ' + token;
    }
    if (opts.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    opts.headers = headers;

    const response = await fetch(url, opts);
    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }
    return { response, data };
  }

  function setMessage(el, text, type) {
    if (!el) return;
    if (!text) {
      el.className = 'alert hidden';
      el.textContent = '';
      return;
    }
    el.className = 'alert alert-' + (type || 'info');
    el.textContent = text;
  }

  function initLoginPage() {
    const authForm = document.getElementById('auth-form');
    if (!authForm) return;

    if (getToken()) {
      window.location.href = '/dashboard.html';
      return;
    }

    let activeAction = 'login';
    const tabLogin = document.getElementById('tab-login');
    const tabRegister = document.getElementById('tab-register');
    const submitBtn = document.getElementById('auth-submit-btn');
    const msgBox = document.getElementById('auth-message');

    function switchTab(action) {
      activeAction = action;
      tabLogin.classList.toggle('active', action === 'login');
      tabRegister.classList.toggle('active', action === 'register');
      submitBtn.textContent = action === 'login' ? 'Sign In to Casino' : 'Register New Player';
      setMessage(msgBox, '', 'info');
    }

    tabLogin.addEventListener('click', () => switchTab('login'));
    tabRegister.addEventListener('click', () => switchTab('register'));

    authForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const username = document.getElementById('username').value.trim();
      const password = document.getElementById('password').value;
      const endpoint = activeAction === 'login' ? '/login' : '/register';

      setMessage(msgBox, '', 'info');
      const { response, data } = await apiFetch(endpoint, {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });

      if (!response.ok || !data || !data.token) {
        setMessage(msgBox, (data && data.error) || 'Authentication failed.', 'error');
        return;
      }

      setToken(data.token);
      window.location.href = '/dashboard.html';
    });
  }

  async function initDashboardPage() {
    const profileSection = document.getElementById('profile-section');
    if (!profileSection) return;

    const logoutBtn = document.getElementById('logout-btn');
    if (logoutBtn) {
      logoutBtn.addEventListener('click', () => {
        clearToken();
        window.location.href = '/login.html';
      });
    }

    const token = getToken();
    if (!token) {
      window.location.href = '/login.html';
      return;
    }

    const statusBanner = document.getElementById('dashboard-message');
    const { response, data } = await apiFetch('/profile');
    if (!response.ok || !data) {
      clearToken();
      window.location.href = '/login.html';
      return;
    }

    document.getElementById('stat-username').textContent = data.user.username;
    document.getElementById('stat-balance').textContent = '$' + Number(data.user.balance || 0).toLocaleString();
    document.getElementById('stat-tier').textContent = String(data.user.tier || 'bronze').toUpperCase();

    const roleBadge = document.getElementById('stat-role');
    roleBadge.textContent = data.user.role;
    roleBadge.className = 'badge ' + (data.user.role === 'admin' ? 'badge-gold' : 'badge-emerald');

    document.getElementById('jwt-status-text').textContent = data.jwtStatus;
    document.getElementById('support-ref-text').textContent = data.user.supportRef || '-';

    const decoded = parseJwt(token);
    document.getElementById('decoded-token-pre').textContent = decoded
      ? JSON.stringify(decoded, null, 2)
      : 'Unable to parse JWT payload.';

    const txBody = document.getElementById('transactions-body');
    txBody.innerHTML = '';
    const txs = data.transactions || [];
    if (txs.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 4;
      td.textContent = 'No transactions recorded yet.';
      tr.appendChild(td);
      txBody.appendChild(tr);
    } else {
      for (const tx of txs) {
        const tr = document.createElement('tr');
        [tx.kind, '$' + tx.amount, tx.note || '-', tx.created_at].forEach((val) => {
          const td = document.createElement('td');
          td.textContent = String(val);
          tr.appendChild(td);
        });
        txBody.appendChild(tr);
      }
    }

    const loadNoticesBtn = document.getElementById('load-notices-btn');
    const noticesList = document.getElementById('notices-list');
    loadNoticesBtn.addEventListener('click', async () => {
      const res = await apiFetch('/api/casino/announcements');
      if (!res.response.ok || !res.data) {
        setMessage(statusBanner, (res.data && res.data.error) || 'Failed to load notices.', 'error');
        return;
      }
      noticesList.innerHTML = '';
      for (const item of res.data.items || []) {
        const box = document.createElement('div');
        box.className = 'stat-box';
        box.style.marginBottom = '10px';

        const title = document.createElement('strong');
        title.textContent = '[' + item.id + '] ' + item.title;
        box.appendChild(title);

        const summary = document.createElement('div');
        summary.className = 'muted';
        summary.style.marginTop = '4px';
        summary.textContent = item.summary;
        box.appendChild(summary);

        if (item.vaultTicket) {
          const ticketEl = document.createElement('div');
          ticketEl.className = 'mono';
          ticketEl.style.marginTop = '6px';
          ticketEl.style.color = '#eab308';
          ticketEl.textContent = 'X-Vault-Ticket: ' + item.vaultTicket;
          box.appendChild(ticketEl);
        }
        noticesList.appendChild(box);
      }
    });
  }

  async function initAdminPage() {
    const adminRoot = document.getElementById('admin-root');
    if (!adminRoot) return;

    const logoutBtn = document.getElementById('logout-btn');
    if (logoutBtn) {
      logoutBtn.addEventListener('click', () => {
        clearToken();
        window.location.href = '/login.html';
      });
    }

    if (!getToken()) {
      window.location.href = '/login.html';
      return;
    }

    const msgBox = document.getElementById('admin-message');
    const vaultPanel = document.getElementById('vault-panel');
    const vaultResult = document.getElementById('vault-result');

    const { response, data } = await apiFetch('/admin');
    if (!response.ok || !data) {
      setMessage(msgBox, (data && data.error) || 'Access denied.', 'error');
      return;
    }

    setMessage(msgBox, data.message + ' (' + data.hint + ')', 'success');
    vaultPanel.classList.remove('hidden');

    const unlockBtn = document.getElementById('unlock-flag-btn');
    unlockBtn.addEventListener('click', async () => {
      const ticket = document.getElementById('vault-ticket-input').value.trim();
      const headers = ticket ? { 'X-Vault-Ticket': ticket } : {};
      const flagRes = await apiFetch('/admin/flag', { headers });

      vaultResult.innerHTML = '';
      if (!flagRes.response.ok || !flagRes.data) {
        const errDiv = document.createElement('div');
        errDiv.className = 'alert alert-error';
        errDiv.textContent = (flagRes.data && flagRes.data.error) || 'Vault request rejected.';
        vaultResult.appendChild(errDiv);
        return;
      }

      const flagBox = document.createElement('div');
      flagBox.className = 'flag-box';
      flagBox.textContent = flagRes.data.flag;
      vaultResult.appendChild(flagBox);
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    initLoginPage();
    initDashboardPage();
    initAdminPage();
  });
})();
