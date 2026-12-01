'use strict';

const $ = sel => document.querySelector(sel);

async function api(method, path, body) {
  const opts = { method, credentials: 'same-origin', headers: {} };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch {}
  if (!res.ok) {
    const err = new Error((data && data.error) || 'Request failed');
    err.status = res.status;
    throw err;
  }
  return data;
}

const setError = (form, msg) => {
  const el = form.querySelector('[data-error]');
  if (el) el.textContent = msg || '';
};

let toastTimer;
function toast(msg) {
  const el = $('#toast');
  el.textContent = msg;
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 2600);
}

function showView(id) {
  document.querySelectorAll('.view').forEach(v => { v.hidden = v.id !== id; });
  $('#topbar').hidden = id !== 'viewProfile';
}

function renderProfile(user) {
  $('#profileName').textContent = user.displayName || user.username;
  $('#profileHandle').textContent = '@' + user.username;
  $('#profileJoined').textContent = 'Joined ' + new Date(user.createdAt).toLocaleDateString(
    undefined, { year: 'numeric', month: 'long', day: 'numeric' });
  $('#profileBio').textContent = user.bio || 'No bio yet.';
  $('#navUser').textContent = user.displayName || user.username;

  const box = $('#avatarBox');
  box.innerHTML = '';
  if (user.avatar) {
    const img = document.createElement('img');
    img.src = user.avatar;
    img.alt = '';
    box.appendChild(img);
  } else {
    box.textContent = (user.displayName || user.username).trim().charAt(0).toUpperCase();
  }

  const f = $('#formProfile');
  if (f) {
    f.displayName.value = user.displayName || '';
    f.email.value = user.email || '';
    f.bio.value = user.bio || '';
  }
}

function busy(button, on) {
  if (button) button.disabled = on;
}

document.querySelectorAll('.tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t === tab));
    const isLogin = tab.dataset.tab === 'login';
    $('#formLogin').hidden = !isLogin;
    $('#formRegister').hidden = isLogin;
    setError($('#formLogin'), '');
    setError($('#formRegister'), '');
  });
});

$('#formRegister').addEventListener('submit', async e => {
  e.preventDefault();
  const form = e.target;
  const btn = form.querySelector('button[type=submit]');
  setError(form, '');

  const username = form.username.value.trim();
  const email = form.email.value.trim();
  const password = form.password.value;

  if (password !== form.confirm.value) {
    return setError(form, 'Passwords do not match.');
  }

  busy(btn, true);
  try {
    const { user } = await api('POST', '/api/register', { username, email, password });
    form.reset();
    renderProfile(user);
    showView('viewProfile');
    toast('Account created.');
  } catch (err) {
    setError(form, err.message);
  } finally {
    busy(btn, false);
  }
});

$('#formLogin').addEventListener('submit', async e => {
  e.preventDefault();
  const form = e.target;
  const btn = form.querySelector('button[type=submit]');
  setError(form, '');

  const login = form.login.value.trim();
  const password = form.password.value;
  if (!login || !password) return setError(form, 'Enter credentials.');

  busy(btn, true);
  try {
    const { user } = await api('POST', '/api/login', { login, password });
    form.reset();
    renderProfile(user);
    showView('viewProfile');
    toast('Signed in.');
  } catch (err) {
    setError(form, err.message);
  } finally {
    busy(btn, false);
  }
});

$('#btnLogout').addEventListener('click', async () => {
  try { await api('POST', '/api/logout'); } catch {}
  $('#formLogin').reset();
  $('#formRegister').reset();
  showView('viewAuth');
  toast('Signed out.');
});

$('#formProfile').addEventListener('submit', async e => {
  e.preventDefault();
  const form = e.target;
  const btn = form.querySelector('button[type=submit]');
  setError(form, '');

  busy(btn, true);
  try {
    const { user } = await api('PATCH', '/api/profile', {
      displayName: form.displayName.value.trim(),
      email: form.email.value.trim(),
      bio: form.bio.value.trim()
    });
    renderProfile(user);
    toast('Profile saved.');
  } catch (err) {
    setError(form, err.message);
  } finally {
    busy(btn, false);
  }
});

$('#avatarInput').addEventListener('change', async e => {
  const input = e.target;
  const file = input.files && input.files[0];
  if (!file) return;

  if (!/^image\/(png|jpeg|webp|gif)$/.test(file.type)) {
    toast('Use a PNG, JPEG, WebP or GIF image.');
    input.value = '';
    return;
  }
  if (file.size > 2 * 1024 * 1024) {
    toast('Image must be 2 MB or smaller.');
    input.value = '';
    return;
  }

  const fd = new FormData();
  fd.append('avatar', file);

  try {
    const res = await fetch('/api/profile/avatar', { method: 'POST', body: fd, credentials: 'same-origin' });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || 'Upload failed.');
    renderProfile(data.user);
    toast('Avatar updated.');
  } catch (err) {
    toast(err.message);
  } finally {
    input.value = '';
  }
});

$('#formPassword').addEventListener('submit', async e => {
  e.preventDefault();
  const form = e.target;
  const btn = form.querySelector('button[type=submit]');
  setError(form, '');

  const current = form.current.value;
  const next = form.next.value;

  if (next !== form.confirm.value) {
    return setError(form, 'New passwords do not match.');
  }

  busy(btn, true);
  try {
    await api('POST', '/api/profile/password', { current, next });
    form.reset();
    toast('Password updated.');
  } catch (err) {
    setError(form, err.message);
  } finally {
    busy(btn, false);
  }
});

$('#btnDelete').addEventListener('click', async () => {
  if (!confirm('Delete this account permanently? This cannot be undone.')) return;
  try {
    await api('DELETE', '/api/account');
    $('#formLogin').reset();
    $('#formRegister').reset();
    showView('viewAuth');
    toast('Account deleted.');
  } catch (err) {
    toast(err.message);
  }
});

(async function boot() {
  try {
    const { user } = await api('GET', '/api/me');
    renderProfile(user);
    showView('viewProfile');
  } catch {
    showView('viewAuth');
  }
})();