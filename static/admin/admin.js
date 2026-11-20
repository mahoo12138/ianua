/* ==========================================================================
   ianua 管理后台 · 交互层（ES module）
   --------------------------------------------------------------------------
   三件事：
     1. MDUI 初始化：跟随系统明暗主题
     2. 复制按钮：data-copy → 剪贴板 + snackbar
     3. 危险操作确认：data-confirm → MDUI 对话框（替代原生 confirm()）

   表单不需要桥接：MDUI 的 FormController 会在 form 的 `formdata` 事件里
   把组件的 name/value 注入提交数据（不是 form-associated custom element，
   而是监听 formdata）。所以 <mdui-text-field name="email"> 直接就能提交，
   不要再额外加隐藏 input，否则会同名重复。
   ========================================================================== */

import { setTheme, snackbar, confirm } from './mdui/mdui.esm.js';

setTheme('auto');

/* --------------------------------------------------------------------------
   复制
   -------------------------------------------------------------------------- */

function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    return navigator.clipboard.writeText(text);
  }
  // 本机 http 调试时 clipboard API 不可用，退回临时 textarea
  return new Promise((resolve, reject) => {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.cssText = 'position:fixed;opacity:0;pointer-events:none';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy') ? resolve() : reject(new Error('copy failed'));
    } catch (e) { reject(e); } finally { document.body.removeChild(ta); }
  });
}

function toast(message) {
  try { snackbar({ message, placement: 'bottom' }); } catch (e) { /* MDUI 未就绪时静默 */ }
}

/* --------------------------------------------------------------------------
   危险操作确认
   -------------------------------------------------------------------------- */

function proceed(el) {
  const form = el.closest('form');
  if (form) {
    // 带上按钮自身的 name/value（例如 action=reset_secret）
    const name = el.getAttribute('name');
    if (name) {
      const h = document.createElement('input');
      h.type = 'hidden';
      h.name = name;
      h.value = el.getAttribute('value') || '';
      form.appendChild(h);
    }
    form.submit();  // 不再触发 submit 事件，避免重复弹确认
    return;
  }
  const href = el.getAttribute('href');
  if (href) window.location.href = href;
}

document.addEventListener('click', (event) => {
  // 打开/关闭对话框与抽屉：按钮只管声明要动哪个 id，不内联脚本
  const opener = event.target.closest('[data-open]');
  if (opener) {
    event.preventDefault();
    const dlg = document.getElementById(opener.getAttribute('data-open'));
    if (dlg) dlg.open = true;
    return;
  }
  const closer = event.target.closest('[data-close]');
  if (closer) {
    event.preventDefault();
    const dlg = document.getElementById(closer.getAttribute('data-close'));
    if (dlg) dlg.open = false;
    return;
  }

  const copyBtn = event.target.closest('[data-copy]');
  if (copyBtn) {
    event.preventDefault();
    copyText(copyBtn.getAttribute('data-copy')).then(() => toast('已复制到剪贴板'), () => toast('复制失败，请手动选择文本'));
    return;
  }

  const danger = event.target.closest('[data-confirm]');
  if (danger) {
    event.preventDefault();
    event.stopImmediatePropagation();
    confirm({
      headline: danger.getAttribute('data-confirm-title') || '确认这项操作？',
      description: danger.getAttribute('data-confirm'),
      confirmText: danger.getAttribute('data-confirm-ok') || '确认',
      cancelText: '取消',
      onConfirm: () => proceed(danger),
    });
  }
}, true);

/* --------------------------------------------------------------------------
   启动后校验：MDUI 是本地静态资源，正常不会失败；
   真被拦掉时给一条明确提示，而不是让用户面对一堆点了没反应的按钮。
   -------------------------------------------------------------------------- */

window.addEventListener('error', (e) => {
  if (e.message && /mdui/i.test(e.message)) {
    toast('组件库加载失败，请刷新页面');
  }
});
