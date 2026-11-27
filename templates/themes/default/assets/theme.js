(function () {
  var reduce = window.matchMedia('(prefers-reduced-motion: reduce)');
  document.addEventListener('pointerdown', function (e) {
    if (reduce.matches) return;
    var btn = e.target.closest('.btn');
    if (!btn || btn.disabled) return;
    var r = btn.getBoundingClientRect();
    var size = Math.max(r.width, r.height) * 2.2;
    var s = document.createElement('span');
    s.className = 'ripple';
    s.style.width = size + 'px';
    s.style.height = size + 'px';
    s.style.left = (e.clientX - r.left - size / 2) + 'px';
    s.style.top = (e.clientY - r.top - size / 2) + 'px';
    btn.appendChild(s);
    if (typeof s.animate === 'function') {
      var anim = s.animate(
        [
          { transform: 'scale(0)', opacity: 0.22 },
          { transform: 'scale(1)', opacity: 0 }
        ],
        { duration: 550, easing: 'cubic-bezier(.2,0,0,1)', fill: 'forwards' }
      );
      anim.onfinish = function () { s.remove(); };
    } else {
      window.setTimeout(function () { s.remove(); }, 550);
    }
  });
})();
