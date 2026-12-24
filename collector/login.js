(function () {
  var form = document.getElementById('f');
  var err = document.getElementById('e');
  var step1 = document.getElementById('step1');
  var step2 = document.getElementById('step2');
  var submit = document.getElementById('submit');
  var verify = document.getElementById('verify');
  var codeInput = document.getElementById('code');
  var pw = document.getElementById('p');
  var pwToggle = document.getElementById('pw-toggle');
  var mfaToken = '';
  var busy = false;

  pwToggle.addEventListener('click', function () {
    var show = pw.type === 'password';
    pw.type = show ? 'text' : 'password';
    pwToggle.textContent = show ? 'Hide' : 'Show';
    pwToggle.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    pwToggle.setAttribute('aria-pressed', show ? 'true' : 'false');
    pw.focus();
  });

  function setBusy(b) {
    busy = b;
    submit.disabled = b;
    verify.disabled = b;
  }
  function showError(msg) { err.textContent = msg || ''; }
  function toStep1() {
    mfaToken = '';
    step2.classList.add('hidden');
    step1.classList.remove('hidden');
    document.getElementById('subtitle').textContent = 'Sign in to your local SENTINEL account.';
    showError('');
    document.getElementById('p').focus();
  }
  function toStep2() {
    step1.classList.add('hidden');
    step2.classList.remove('hidden');
    document.getElementById('subtitle').textContent =
      'Two-factor authentication is required for this account.';
    showError('');
    codeInput.value = '';
    codeInput.focus();
  }

  async function parse(r) {
    try { return await r.json(); } catch (e) { return {}; }
  }
  function messageFor(j, r) {
    if (r.status === 429) {
      var wait = j.retry_after ? ' Try again in ' + j.retry_after + 's.' : '';
      return 'Too many attempts.' + wait;
    }
    if (r.status === 403 && j.error === 'account disabled') return 'This account is disabled. Contact an administrator.';
    if (r.status === 401 && j.error) return j.error.charAt(0).toUpperCase() + j.error.slice(1) + '.';
    return j.error || ('Sign-in failed (' + r.status + '). Try again.');
  }

  form.addEventListener('submit', async function (ev) {
    ev.preventDefault();
    if (busy) return;
    showError('');
    setBusy(true);
    try {
      if (!mfaToken) {
        var username = document.getElementById('u').value.trim();
        var password = pw.value;
        if (!username || !password) { showError('Enter your username and password.'); return; }
        var r = await fetch('/api/v1/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ username: username, password: password })
        });
        var j = await parse(r);
        if (r.ok && j.totp_required && j.mfa_token) {
          mfaToken = j.mfa_token;
          pw.value = '';
          toStep2();
          return;
        }
        if (r.ok && j.ok) { location.href = '/'; return; }
        showError(messageFor(j, r));
      } else {
        var code = codeInput.value.trim();
        if (!code) { showError('Enter the 6-digit authenticator code or a recovery code.'); return; }
        var r2 = await fetch('/api/v1/login/totp', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ mfa_token: mfaToken, code: code })
        });
        var j2 = await parse(r2);
        if (r2.ok && j2.ok) { location.href = '/'; return; }
        if (r2.status === 401 && /challenge expired/i.test(j2.error || '')) {
          toStep1();
          showError('That code expired. Enter your username and password again.');
          return;
        }
        showError(messageFor(j2, r2));
      }
    } catch (e) {
      showError('Cannot reach the hub. Check that sentinel-hub is running.');
    } finally {
      setBusy(false);
    }
  });

  document.getElementById('back').addEventListener('click', toStep1);
  document.getElementById('u').addEventListener('input', function () { showError(''); });
})();
