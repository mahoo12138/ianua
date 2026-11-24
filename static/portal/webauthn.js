(function () {
  'use strict';

  if (!window.PublicKeyCredential || !navigator.credentials) {
    return;
  }

  function b64uToBuf(str) {
    var pad = '='.repeat((4 - (str.length % 4)) % 4);
    var b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out.buffer;
  }

  function bufToB64u(buf) {
    var bytes = new Uint8Array(buf);
    var bin = '';
    for (var i = 0; i < bytes.length; i++) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function prepCreationOptions(pk) {
    pk.challenge = b64uToBuf(pk.challenge);
    if (pk.user && pk.user.id) {
      pk.user.id = b64uToBuf(pk.user.id);
    }
    if (Array.isArray(pk.excludeCredentials)) {
      pk.excludeCredentials = pk.excludeCredentials.map(function (c) {
        return Object.assign({}, c, { id: b64uToBuf(c.id) });
      });
    }
    return pk;
  }

  function prepRequestOptions(pk) {
    pk.challenge = b64uToBuf(pk.challenge);
    if (Array.isArray(pk.allowCredentials)) {
      pk.allowCredentials = pk.allowCredentials.map(function (c) {
        return Object.assign({}, c, { id: b64uToBuf(c.id) });
      });
    }
    return pk;
  }

  function serializeAttestation(cred) {
    var transports = typeof cred.response.getTransports === 'function'
      ? cred.response.getTransports()
      : [];
    return {
      id: cred.id,
      rawId: bufToB64u(cred.rawId),
      type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment || undefined,
      response: {
        clientDataJSON: bufToB64u(cred.response.clientDataJSON),
        attestationObject: bufToB64u(cred.response.attestationObject),
        transports: transports
      }
    };
  }

  function serializeAssertion(cred) {
    var resp = {
      clientDataJSON: bufToB64u(cred.response.clientDataJSON),
      authenticatorData: bufToB64u(cred.response.authenticatorData),
      signature: bufToB64u(cred.response.signature)
    };
    if (cred.response.userHandle) {
      resp.userHandle = bufToB64u(cred.response.userHandle);
    }
    return {
      id: cred.id,
      rawId: bufToB64u(cred.rawId),
      type: cred.type,
      authenticatorAttachment: cred.authenticatorAttachment || undefined,
      response: resp
    };
  }

  function showErr(msg) {
    var el = document.getElementById('wa-err');
    if (!el) return;
    el.textContent = msg;
    el.hidden = false;
  }

  function clearErr() {
    var el = document.getElementById('wa-err');
    if (!el) return;
    el.textContent = '';
    el.hidden = true;
  }

  async function postJSON(url, csrf, body) {
    var res = await fetch(url, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrf || ''
      },
      body: JSON.stringify(body || {})
    });
    var data = {};
    try {
      data = await res.json();
    } catch (_) {}
    return { ok: res.ok, status: res.status, data: data };
  }

  // 1. Passwordless Passkey Login (explicit button + Conditional UI)
  var passkeyBtn = document.getElementById('btn-passkey-login');
  if (passkeyBtn) {
    passkeyBtn.hidden = false;
    var prefix = passkeyBtn.getAttribute('data-prefix') || '';
    var csrf = passkeyBtn.getAttribute('data-csrf') || '';
    var authReq = passkeyBtn.getAttribute('data-auth-req') || '';
    var returnTo = passkeyBtn.getAttribute('data-return-to') || '';
    var condCtrl = null;

    async function completePasskeyAssertion(challengeId, cred) {
      var fin = await postJSON(prefix + '/webauthn/login/finish', csrf, {
        challenge_id: challengeId,
        auth_req: authReq,
        return_to: returnTo,
        credential: serializeAssertion(cred)
      });
      if (!fin.ok) {
        showErr(fin.data.error || '通行密钥登录失败，请重试。');
        return;
      }
      window.location.assign(fin.data.redirect || (prefix + '/welcome'));
    }

    if (typeof PublicKeyCredential.isConditionalMediationAvailable === 'function') {
      PublicKeyCredential.isConditionalMediationAvailable().then(async function (avail) {
        if (!avail) return;
        condCtrl = new AbortController();
        try {
          var begin = await postJSON(prefix + '/webauthn/login/begin', csrf, {});
          if (!begin.ok || !begin.data.publicKey) return;
          var cred = await navigator.credentials.get({
            publicKey: prepRequestOptions(begin.data.publicKey),
            mediation: 'conditional',
            signal: condCtrl.signal
          });
          if (cred) {
            await completePasskeyAssertion(begin.data.challenge_id, cred);
          }
        } catch (err) {
          if (err && err.name !== 'AbortError') {
            // Silent ignore for passive conditional UI errors
          }
        }
      }).catch(function () {});
    }

    passkeyBtn.addEventListener('click', async function () {
      clearErr();
      if (condCtrl) {
        condCtrl.abort();
        condCtrl = null;
      }
      passkeyBtn.disabled = true;
      try {
        var begin = await postJSON(prefix + '/webauthn/login/begin', csrf, {});
        if (!begin.ok || !begin.data.publicKey) {
          showErr(begin.data.error || '无法发起通行密钥登录。');
          return;
        }
        var cred = await navigator.credentials.get({
          publicKey: prepRequestOptions(begin.data.publicKey)
        });
        if (cred) {
          await completePasskeyAssertion(begin.data.challenge_id, cred);
        }
      } catch (err) {
        if (!err || err.name !== 'AbortError' && err.name !== 'NotAllowedError') {
          showErr('通行密钥验证失败，请重试。');
        }
      } finally {
        passkeyBtn.disabled = false;
      }
    });
  }

  // 2. Second-Factor Hardware Security Key MFA
  var mfaBtn = document.getElementById('btn-mfa-webauthn');
  if (mfaBtn) {
    var mfaPrefix = mfaBtn.getAttribute('data-prefix') || '';
    var mfaCSRF = mfaBtn.getAttribute('data-csrf') || '';
    mfaBtn.addEventListener('click', async function () {
      clearErr();
      mfaBtn.disabled = true;
      try {
        var begin = await postJSON(mfaPrefix + '/mfa/webauthn/begin', mfaCSRF, {});
        if (!begin.ok || !begin.data.publicKey) {
          if (begin.data.redirect) {
            window.location.assign(begin.data.redirect);
            return;
          }
          showErr(begin.data.error || '无法发起安全密钥验证。');
          return;
        }
        var cred = await navigator.credentials.get({
          publicKey: prepRequestOptions(begin.data.publicKey)
        });
        if (!cred) return;
        var fin = await postJSON(mfaPrefix + '/mfa/webauthn/finish', mfaCSRF, {
          challenge_id: begin.data.challenge_id,
          credential: serializeAssertion(cred)
        });
        if (!fin.ok) {
          if (fin.data.redirect) {
            window.location.assign(fin.data.redirect);
            return;
          }
          showErr(fin.data.error || '安全密钥验证失败，请重试。');
          return;
        }
        window.location.assign(fin.data.redirect || (mfaPrefix + '/welcome'));
      } catch (err) {
        if (!err || (err.name !== 'AbortError' && err.name !== 'NotAllowedError')) {
          showErr('安全密钥验证失败，请重试。');
        }
      } finally {
        mfaBtn.disabled = false;
      }
    });
  }

  // 3. Settings Credential Enrollment (dialog-based passkey / webauthn)
  var waDlg = document.getElementById('dlg-wa-add');
  var waForm = document.getElementById('wa-add-form');
  if (waDlg && waForm) {
    var waNameInput = document.getElementById('f_wa_name');
    var waDlgErr = document.getElementById('wa-dlg-err');
    var waSubmit = document.getElementById('btn-wa-submit');
    var sPrefix = waDlg.getAttribute('data-prefix') || '';
    var sCSRF = waDlg.getAttribute('data-csrf') || '';

    function showDlgErr(msg) {
      if (waDlgErr) {
        waDlgErr.textContent = msg;
        waDlgErr.hidden = false;
      } else {
        showErr(msg);
      }
    }

    function clearDlgErr() {
      if (waDlgErr) {
        waDlgErr.textContent = '';
        waDlgErr.hidden = true;
      }
      clearErr();
    }

    function handleReauthResponse(res, kind, nameVal) {
      var ctrl = window.__ianuaSettings;
      if (res.status === 403 && res.data.reauth_required && ctrl) {
        ctrl.markStale();
        waDlg.close();
        if (ctrl.requireReauth(function () { ctrl.openAddKeyDialog(kind, nameVal); })) {
          return true;
        }
      }
      if (res.data.reauth_url) {
        window.location.assign(res.data.reauth_url);
        return true;
      }
      return false;
    }

    waForm.addEventListener('submit', async function (e) {
      e.preventDefault();
      clearDlgErr();
      var kind = waForm.getAttribute('data-kind') || 'passkey';
      var nameVal = waNameInput ? (waNameInput.value || '') : '';

      if (waSubmit) {
        waSubmit.disabled = true;
        waSubmit.textContent = '等待设备验证...';
      }
      try {
        var begin = await postJSON(sPrefix + '/settings/webauthn/begin', sCSRF, { kind: kind });
        if (!begin.ok) {
          if (handleReauthResponse(begin, kind, nameVal)) return;
          showDlgErr(begin.data.error || '无法发起密钥注册。');
          return;
        }
        var cred = await navigator.credentials.create({
          publicKey: prepCreationOptions(begin.data.publicKey)
        });
        if (!cred) return;
        var fin = await postJSON(sPrefix + '/settings/webauthn/finish', sCSRF, {
          challenge_id: begin.data.challenge_id,
          kind: kind,
          name: nameVal,
          credential: serializeAttestation(cred)
        });
        if (!fin.ok) {
          if (handleReauthResponse(fin, kind, nameVal)) return;
          showDlgErr(fin.data.error || '密钥保存失败，请重试。');
          return;
        }
        window.location.assign(fin.data.redirect || (sPrefix + '/settings?tab=webauthn'));
      } catch (err) {
        if (!err || (err.name !== 'AbortError' && err.name !== 'NotAllowedError')) {
          showDlgErr('浏览器未能完成密钥注册，请检查设备权限后重试。');
        }
      } finally {
        if (waSubmit) {
          waSubmit.disabled = false;
          waSubmit.textContent = '继续添加';
        }
      }
    });
  }
})();
