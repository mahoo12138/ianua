(function (global) {
  'use strict';

  var DICTS = {
    'zh-CN': {
      passkeyButton: '使用通行密钥登录',
      securityKeyButton: '使用安全密钥验证',
      passkeyUnsupported: '当前浏览器环境不支持通行密钥。',
      passkeyFailed: '通行密钥登录失败，请重试。',
      securityKeyFailed: '安全密钥验证失败，请重试。',
      verificationSent: '验证码已重新发送，请注意查收。',
      emailLoginSent: '如果该邮箱已注册，我们已发送 6 位登录验证码及快捷登录链接。',
      errors: {
        csrf_invalid: '安全校验失败，请刷新页面后重试。',
        origin_mismatch: '请求来源校验失败。',
        invalid_credentials: '邮箱或密码不正确。',
        email_login_disabled: '当前站点未启用邮箱无密码登录。',
        registration_disabled: '当前站点已关闭自助注册，请联系管理员创建账号。',
        registration_failed: '无法完成注册，请检查邮箱或直接尝试登录、找回密码。',
        invitation_invalid: '邀请链接无效、已过期或已达使用次数上限。',
        invitation_email_mismatch: '该邀请链接仅限指定邮箱注册。',
        weak_password: '密码长度需在 8 到 128 个字符之间，且不能使用常见弱口令或与邮箱相同。',
        invalid_email: '请输入有效的邮箱地址。',
        invalid_name: '昵称长度不能超过 64 个字符。',
        invalid_code: '验证码无效或已过期，请重新获取。',
        rate_limited: '操作过于频繁，请稍后再试。',
        mfa_code_invalid: '验证码无效或已使用，请重试。',
        mfa_challenge_invalid: '两步验证会话已失效或尝试次数过多，请重新登录。',
        webauthn_invalid: '通行密钥或安全密钥校验失败，请重试。',
        webauthn_cloned: '检测到安全密钥计数异常，已拒绝登录。',
        captcha_unfinished: '人机验证未完成，请先完成验证。',
        captcha_failed: '人机验证未通过，请重试。',
        captcha_unavailable: '验证服务暂时不可用，请稍后重试。',
        service_busy: '认证服务当前较繁忙，请稍后重试。',
        internal_error: '系统内部错误，请稍后重试。'
      }
    },
    'en-US': {
      passkeyButton: 'Sign in with a passkey',
      securityKeyButton: 'Verify with security key',
      passkeyUnsupported: 'Passkeys are unavailable in this browser.',
      passkeyFailed: 'Passkey sign-in failed. Please try again.',
      securityKeyFailed: 'Security key verification failed. Please try again.',
      verificationSent: 'Verification code resent. Please check your inbox.',
      emailLoginSent: 'If that email is registered, a 6-digit code and sign-in link have been sent.',
      errors: {
        csrf_invalid: 'Security verification failed. Please refresh and try again.',
        origin_mismatch: 'Request origin check failed.',
        invalid_credentials: 'Incorrect email or password.',
        email_login_disabled: 'Email passwordless sign-in is currently disabled.',
        registration_disabled: 'Self-registration is currently disabled.',
        registration_failed: 'Unable to complete registration.',
        invitation_invalid: 'Invitation link is invalid, expired, or has reached its usage limit.',
        invitation_email_mismatch: 'This invitation link is restricted to a different email address.',
        weak_password: 'Password must be 8–128 characters, not a common weak password, and not match your email.',
        invalid_email: 'Please enter a valid email address.',
        invalid_name: 'Display name cannot exceed 64 characters.',
        invalid_code: 'Invalid or expired verification code.',
        rate_limited: 'Too many requests. Please try again later.',
        mfa_code_invalid: 'Invalid or already used verification code.',
        mfa_challenge_invalid: 'Two-factor session expired. Please sign in again.',
        webauthn_invalid: 'Passkey or security key verification failed.',
        webauthn_cloned: 'Security key counter anomaly detected.',
        captcha_unfinished: 'Please complete the human verification challenge.',
        captcha_failed: 'Human verification failed. Please retry.',
        captcha_unavailable: 'Verification service temporarily unavailable.',
        service_busy: 'Authentication service is busy. Please try again shortly.',
        internal_error: 'Internal server error. Please try again.'
      }
    }
  };

  var cachedContext = null;
  var conditionalAbort = null;

  function readContext() {
    if (cachedContext) return cachedContext;
    var el = document.getElementById('ianua-context');
    if (el && el.textContent) {
      try {
        cachedContext = JSON.parse(el.textContent);
        return cachedContext;
      } catch (_) {}
    }
    cachedContext = {
      api_version: 2,
      flow: 'login',
      locale: 'zh-CN',
      base_path: '',
      csrf_token: '',
      theme: 'default',
      branding: { site_name: 'ianua' },
      policy: {},
      captcha: { enabled: false },
      passkey: { enabled: false },
      oauth_providers: [],
      params: {},
      state: {},
      urls: {}
    };
    return cachedContext;
  }

  function getLocale() {
    var ctx = readContext();
    return ctx.locale === 'en-US' ? 'en-US' : 'zh-CN';
  }

  function setLocale(locale) {
    var next = locale === 'en-US' ? 'en-US' : 'zh-CN';
    var ctx = readContext();
    ctx.locale = next;
    document.cookie = 'ianua_locale=' + encodeURIComponent(next) + '; Path=/; Max-Age=31536000; SameSite=Lax';
    return next;
  }

  function t(key) {
    var dict = DICTS[getLocale()] || DICTS['zh-CN'];
    var parts = String(key).split('.');
    var cur = dict;
    for (var i = 0; i < parts.length; i++) {
      if (cur && Object.prototype.hasOwnProperty.call(cur, parts[i])) {
        cur = cur[parts[i]];
      } else {
        return key;
      }
    }
    return typeof cur === 'string' ? cur : key;
  }

  function translateError(err) {
    if (!err) return t('errors.internal_error');
    var code = err.code || (err.error && err.error.code);
    if (code) {
      var dict = DICTS[getLocale()] || DICTS['zh-CN'];
      if (dict.errors && dict.errors[code]) {
        if (getLocale() === 'zh-CN' && err.message) {
          return err.message;
        }
        return dict.errors[code];
      }
    }
    if (err.message) return err.message;
    return t('errors.internal_error');
  }

  function url(path) {
    var ctx = readContext();
    var base = ctx.base_path || '';
    if (!path) return base || '/';
    return path.charAt(0) === '/' ? base + path : base + '/' + path;
  }

  function navigate(target) {
    window.location.assign(target || url('/welcome'));
  }

  async function request(method, path, body) {
    var ctx = readContext();
    var headers = {
      'Content-Type': 'application/json'
    };
    if (ctx.csrf_token && method !== 'GET' && method !== 'HEAD') {
      headers['X-CSRF-Token'] = ctx.csrf_token;
    }
    var res = await fetch(url(path), {
      method: method,
      credentials: 'same-origin',
      headers: headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    var payload = {};
    try {
      payload = await res.json();
    } catch (_) {}
    if (!res.ok) {
      var errObj = payload && payload.error ? payload.error : {};
      var e = new Error(errObj.message || ('HTTP ' + res.status));
      e.code = errObj.code || 'internal_error';
      e.status = res.status;
      e.fields = errObj.fields || null;
      throw e;
    }
    if (payload && typeof payload.csrf_token === 'string' && payload.csrf_token) {
      ctx.csrf_token = payload.csrf_token;
    }
    return payload;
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

  function prepRequestOptions(pk) {
    var copy = Object.assign({}, pk);
    copy.challenge = b64uToBuf(pk.challenge);
    if (Array.isArray(pk.allowCredentials)) {
      copy.allowCredentials = pk.allowCredentials.map(function (c) {
        return Object.assign({}, c, { id: b64uToBuf(c.id) });
      });
    }
    return copy;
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

  function abortConditionalPasskey() {
    if (conditionalAbort) {
      conditionalAbort.abort();
      conditionalAbort = null;
    }
  }

  async function login(params) {
    return request('POST', '/api/v1/auth/login', params || {});
  }

  async function requestEmailLogin(params) {
    return request('POST', '/api/v1/auth/email-login/request', params || {});
  }

  async function confirmEmailLogin(params) {
    return request('POST', '/api/v1/auth/email-login/confirm', params || {});
  }

  async function loginWithPasskey(opts) {
    var cfg = opts || {};
    var ctx = readContext();
    if (!window.PublicKeyCredential || !navigator.credentials) {
      var unsup = new Error(t('passkeyUnsupported'));
      unsup.code = 'webauthn_invalid';
      throw unsup;
    }
    if (!cfg.conditional) {
      abortConditionalPasskey();
    }
    var begin = await request('POST', '/api/v1/auth/passkey/begin', {});
    var getOpts = {
      publicKey: prepRequestOptions(begin.publicKey)
    };
    if (cfg.conditional) {
      conditionalAbort = new AbortController();
      getOpts.mediation = 'conditional';
      getOpts.signal = conditionalAbort.signal;
    }
    var cred = await navigator.credentials.get(getOpts);
    if (!cred) return null;
    return request('POST', '/api/v1/auth/passkey/finish', {
      challenge_id: begin.challenge_id,
      auth_req: cfg.auth_req !== undefined ? cfg.auth_req : (ctx.params && ctx.params.auth_req) || '',
      return_to: cfg.return_to !== undefined ? cfg.return_to : (ctx.params && ctx.params.return_to) || '',
      credential: serializeAssertion(cred)
    });
  }

  async function verifyMFATOTP(params) {
    return request('POST', '/api/v1/auth/mfa/totp', params || {});
  }

  async function verifyMFARecovery(params) {
    return request('POST', '/api/v1/auth/mfa/recovery', params || {});
  }

  async function verifyMFAWebAuthn() {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      var unsup = new Error(t('securityKeyFailed'));
      unsup.code = 'webauthn_invalid';
      throw unsup;
    }
    var begin = await request('POST', '/api/v1/auth/mfa/webauthn/begin', {});
    var cred = await navigator.credentials.get({
      publicKey: prepRequestOptions(begin.publicKey)
    });
    if (!cred) return null;
    return request('POST', '/api/v1/auth/mfa/webauthn/finish', {
      challenge_id: begin.challenge_id,
      credential: serializeAssertion(cred)
    });
  }

  async function register(params) {
    return request('POST', '/api/v1/auth/registration', params || {});
  }

  async function requestRecovery(params) {
    return request('POST', '/api/v1/auth/recovery/request', params || {});
  }

  async function confirmRecovery(params) {
    return request('POST', '/api/v1/auth/recovery/confirm', params || {});
  }

  async function resendVerification() {
    return request('POST', '/api/v1/auth/verification/resend', {});
  }

  async function confirmVerification(params) {
    return request('POST', '/api/v1/auth/verification/confirm', params || {});
  }

  async function submitConsent(params) {
    return request('POST', '/api/v1/auth/consent', params || {});
  }

  async function logout(params) {
    return request('POST', '/api/v1/auth/logout', params || {});
  }

  function displayMessage(selector, msg) {
    var els = document.querySelectorAll(selector);
    els.forEach(function (el) {
      if (msg) {
        el.textContent = msg;
        el.hidden = false;
      } else {
        el.textContent = '';
        el.hidden = true;
      }
    });
  }

  function showError(msg) {
    if (document.querySelector('[data-ianua-error]')) {
      displayMessage('[data-ianua-error]', msg);
      return;
    }
    var waErr = document.getElementById('wa-err');
    if (waErr) {
      waErr.textContent = msg || '';
      waErr.hidden = !msg;
    }
  }

  function showNotice(msg) {
    displayMessage('[data-ianua-msg]', msg);
  }

  // ---------- Web Components ----------

  function registerComponents() {
    if (typeof customElements === 'undefined') return;

    if (!customElements.get('ianua-captcha')) {
      class IanuaCaptcha extends HTMLElement {
        connectedCallback() {
          var ctx = readContext();
          var enabled = ctx.captcha && ctx.captcha.enabled;
          var challenge = this.getAttribute('challenge') || (ctx.captcha && ctx.captcha.challenge_url) || '';
          if (!enabled || !challenge) {
            this.hidden = true;
            return;
          }
          if (this.querySelector('altcha-widget')) return;
          this.hidden = false;
          var wrapper = document.createElement('div');
          wrapper.className = 'field';
          var widget = document.createElement('altcha-widget');
          widget.setAttribute('challenge', challenge);
          widget.setAttribute('auto', 'onload');
          wrapper.appendChild(widget);
          this.appendChild(wrapper);
        }

        get payload() {
          var input = this.querySelector('input[name="altcha"]');
          return input ? input.value || '' : '';
        }
      }
      customElements.define('ianua-captcha', IanuaCaptcha);
    }

    if (!customElements.get('ianua-passkey-button')) {
      class IanuaPasskeyButton extends HTMLElement {
        connectedCallback() {
          var ctx = readContext();
          var reauth = !!(ctx.params && ctx.params.reauth);
          if (reauth || !window.PublicKeyCredential || !navigator.credentials || !(ctx.passkey && ctx.passkey.enabled)) {
            this.hidden = true;
            return;
          }
          if (this._mounted) return;
          this._mounted = true;
          this.hidden = false;

          var btn = document.createElement('button');
          btn.type = 'button';
          btn.id = this.getAttribute('button-id') || 'btn-passkey-login';
          btn.className = this.getAttribute('button-class') || 'btn ghost mt-sm';
          btn.textContent = this.getAttribute('label') || t('passkeyButton');
          this.appendChild(btn);

          var authReq = this.getAttribute('auth-req') || (ctx.params && ctx.params.auth_req) || '';
          var returnTo = this.getAttribute('return-to') || (ctx.params && ctx.params.return_to) || '';

          if (typeof PublicKeyCredential.isConditionalMediationAvailable === 'function') {
            PublicKeyCredential.isConditionalMediationAvailable().then(function (avail) {
              if (!avail) return;
              loginWithPasskey({ auth_req: authReq, return_to: returnTo, conditional: true })
                .then(function (res) {
                  if (res && res.redirect) navigate(res.redirect);
                })
                .catch(function () {});
            }).catch(function () {});
          }

          btn.addEventListener('click', async function () {
            showError('');
            btn.disabled = true;
            try {
              var res = await loginWithPasskey({ auth_req: authReq, return_to: returnTo, conditional: false });
              if (res && res.redirect) {
                navigate(res.redirect);
              }
            } catch (err) {
              if (!err || (err.name !== 'AbortError' && err.name !== 'NotAllowedError')) {
                showError(translateError(err) || t('passkeyFailed'));
              }
            } finally {
              btn.disabled = false;
            }
          });
        }
      }
      customElements.define('ianua-passkey-button', IanuaPasskeyButton);
    }

    if (!customElements.get('ianua-mfa-webauthn-button')) {
      class IanuaMFAWebAuthnButton extends HTMLElement {
        connectedCallback() {
          if (this._mounted) return;
          this._mounted = true;
          var ctx = readContext();
          var btn = document.createElement('button');
          btn.type = 'button';
          btn.id = this.getAttribute('button-id') || 'btn-mfa-webauthn';
          btn.className = this.getAttribute('button-class') || 'btn';
          btn.setAttribute('data-prefix', ctx.base_path || '');
          btn.setAttribute('data-csrf', ctx.csrf_token || '');
          btn.textContent = this.getAttribute('label') || t('securityKeyButton');
          this.appendChild(btn);

          btn.addEventListener('click', async function () {
            showError('');
            btn.disabled = true;
            try {
              var res = await verifyMFAWebAuthn();
              if (res && res.redirect) {
                navigate(res.redirect);
              }
            } catch (err) {
              if (err && err.code === 'mfa_challenge_invalid') {
                navigate(url('/login?err=' + encodeURIComponent(translateError(err))));
                return;
              }
              if (!err || (err.name !== 'AbortError' && err.name !== 'NotAllowedError')) {
                showError(translateError(err) || t('securityKeyFailed'));
              }
            } finally {
              btn.disabled = false;
            }
          });
        }
      }
      customElements.define('ianua-mfa-webauthn-button', IanuaMFAWebAuthnButton);
    }

    if (!customElements.get('ianua-oauth-buttons')) {
      class IanuaOAuthButtons extends HTMLElement {
        connectedCallback() {
          var ctx = readContext();
          var providers = Array.isArray(ctx.oauth_providers) ? ctx.oauth_providers : [];
          if (!providers.length) {
            this.hidden = true;
            return;
          }
          if (this._mounted) return;
          this._mounted = true;
          this.hidden = false;
          var wrap = document.createElement('div');
          wrap.className = 'ianua-oauth-list';
          providers.forEach(function (p) {
            var a = document.createElement('a');
            a.className = 'btn ghost btn-link';
            a.href = p.url;
            a.textContent = p.name;
            wrap.appendChild(a);
          });
          this.appendChild(wrap);
        }
      }
      customElements.define('ianua-oauth-buttons', IanuaOAuthButtons);
    }
  }

  // ---------- Progressive Enhancement Bindings ----------

  function bindInteractiveDOM() {
    document.addEventListener('error', function (e) {
      var target = e.target;
      if (target && target.tagName === 'IMG' && target.classList && target.classList.contains('avatar-img')) {
        target.remove();
      }
    }, true);

    var backBtns = document.querySelectorAll('[data-action="back"]');
    backBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        history.back();
      });
    });

    // MFA tab switcher
    var modeEl = document.getElementById('mfa_mode');
    var formEl = document.getElementById('mfa-form');
    var totpBox = document.getElementById('mfa-totp-box');
    var waBox = document.getElementById('mfa-webauthn-box');
    var rcBox = document.getElementById('mfa-recovery-box');
    var totpIn = document.getElementById('f_totp');
    var rcIn = document.getElementById('f_recovery');
    var switches = [].slice.call(document.querySelectorAll('[data-mfa-mode]'));
    if (switches.length) {
      var setMode = function (target) {
        if (modeEl) modeEl.value = target;
        if (formEl) formEl.hidden = (target === 'webauthn');
        if (totpBox) totpBox.hidden = (target !== 'totp');
        if (waBox) waBox.hidden = (target !== 'webauthn');
        if (rcBox) rcBox.hidden = (target !== 'recovery');
        switches.forEach(function (a) {
          a.hidden = (a.getAttribute('data-mfa-mode') === target);
        });
        showError('');
        if (target === 'totp' && totpIn) totpIn.focus();
        if (target === 'recovery' && rcIn) rcIn.focus();
      };
      switches.forEach(function (a) {
        a.addEventListener('click', function (e) {
          e.preventDefault();
          setMode(a.getAttribute('data-mfa-mode'));
        });
      });
    }

    // Intercept HTML auth forms when JS runtime is active
    var forms = document.querySelectorAll('form[data-ianua-form]');
    forms.forEach(function (form) {
      form.addEventListener('submit', async function (e) {
        if (!window.fetch) return;
        e.preventDefault();
        showError('');

        var kind = form.getAttribute('data-ianua-form');
        var fd = new FormData(form);
        var submitBtn = e.submitter || form.querySelector('button[type="submit"]');
        if (submitBtn) submitBtn.disabled = true;

        try {
          var altchaVal = String(fd.get('altcha') || '');
          if (!altchaVal) {
            var cap = form.querySelector('ianua-captcha');
            if (cap && cap.payload) altchaVal = cap.payload;
          }

          if (kind === 'login') {
            var res = await login({
              email: String(fd.get('email') || ''),
              password: String(fd.get('password') || ''),
              auth_req: String(fd.get('auth_req') || ''),
              return_to: String(fd.get('return_to') || ''),
              reauth: String(fd.get('reauth') || '') === '1',
              altcha: altchaVal
            });
            navigate(res.redirect);
          } else if (kind === 'email-login-request') {
            var reqEmail = String(fd.get('email') || '');
            var reqAuthReq = String(fd.get('auth_req') || '');
            var reqReturnTo = String(fd.get('return_to') || '');
            await requestEmailLogin({
              email: reqEmail,
              auth_req: reqAuthReq,
              return_to: reqReturnTo,
              altcha: altchaVal
            });
            var nextUrl = '/login?mode=email&step=confirm&email=' + encodeURIComponent(reqEmail);
            if (reqAuthReq) nextUrl += '&auth_req=' + encodeURIComponent(reqAuthReq);
            if (reqReturnTo) nextUrl += '&return_to=' + encodeURIComponent(reqReturnTo);
            navigate(url(nextUrl));
          } else if (kind === 'email-login-confirm') {
            var codeRes = await confirmEmailLogin({
              email: String(fd.get('email') || ''),
              code: String(fd.get('code') || ''),
              auth_req: String(fd.get('auth_req') || ''),
              return_to: String(fd.get('return_to') || '')
            });
            navigate(codeRes.redirect);
          } else if (kind === 'email-magic-confirm') {
            var magicRes = await confirmEmailLogin({
              token: String(fd.get('token') || ''),
              auth_req: String(fd.get('auth_req') || ''),
              return_to: String(fd.get('return_to') || '')
            });
            navigate(magicRes.redirect);
          } else if (kind === 'registration') {
            var regRes = await register({
              email: String(fd.get('email') || ''),
              name: String(fd.get('name') || ''),
              password: String(fd.get('password') || ''),
              auth_req: String(fd.get('auth_req') || ''),
              return_to: String(fd.get('return_to') || ''),
              invite: String(fd.get('invite') || ''),
              altcha: altchaVal
            });
            navigate(regRes.redirect);
          } else if (kind === 'mfa') {
            var mfaMode = String(fd.get('mode') || 'totp');
            var mfaRes = mfaMode === 'recovery'
              ? await verifyMFARecovery({ recovery_code: String(fd.get('recovery_code') || '') })
              : await verifyMFATOTP({ code: String(fd.get('code') || '') });
            navigate(mfaRes.redirect);
          } else if (kind === 'recovery-request') {
            var recEmail = String(fd.get('email') || '');
            await requestRecovery({ email: recEmail, altcha: altchaVal });
            navigate(url('/recovery?step=confirm&email=' + encodeURIComponent(recEmail)));
          } else if (kind === 'recovery-confirm') {
            var confRes = await confirmRecovery({
              email: String(fd.get('email') || ''),
              code: String(fd.get('code') || ''),
              password: String(fd.get('password') || '')
            });
            navigate(confRes.redirect);
          } else if (kind === 'verification-confirm') {
            var vcRes = await confirmVerification({
              code: String(fd.get('code') || ''),
              auth_req: String(fd.get('auth_req') || '')
            });
            navigate(vcRes.redirect);
          } else if (kind === 'verification-resend') {
            await resendVerification();
            showNotice(t('verificationSent'));
          } else if (kind === 'consent') {
            var decision = submitBtn && submitBtn.name === 'decision' ? submitBtn.value : 'accept';
            var conRes = await submitConsent({
              auth_req: String(fd.get('auth_req') || ''),
              decision: decision
            });
            navigate(conRes.redirect);
          } else if (kind === 'logout') {
            var outRes = await logout({ oidc_logout: String(fd.get('oidc_logout') || '') });
            navigate(outRes.redirect);
          }
        } catch (err) {
          if (err && err.code === 'mfa_challenge_invalid') {
            navigate(url('/login?err=' + encodeURIComponent(translateError(err))));
            return;
          }
          showError(translateError(err));
        } finally {
          if (submitBtn) submitBtn.disabled = false;
        }
      });
    });
  }

  global.IanuaAuth = {
    version: 2,
    getContext: readContext,
    getLocale: getLocale,
    setLocale: setLocale,
    t: t,
    translateError: translateError,
    url: url,
    request: request,
    navigate: navigate,
    login: login,
    requestEmailLogin: requestEmailLogin,
    confirmEmailLogin: confirmEmailLogin,
    loginWithPasskey: loginWithPasskey,
    abortConditionalPasskey: abortConditionalPasskey,
    verifyMFATOTP: verifyMFATOTP,
    verifyMFARecovery: verifyMFARecovery,
    verifyMFAWebAuthn: verifyMFAWebAuthn,
    register: register,
    requestRecovery: requestRecovery,
    confirmRecovery: confirmRecovery,
    resendVerification: resendVerification,
    confirmVerification: confirmVerification,
    submitConsent: submitConsent,
    logout: logout
  };

  registerComponents();
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bindInteractiveDOM);
  } else {
    bindInteractiveDOM();
  }
})(window);
