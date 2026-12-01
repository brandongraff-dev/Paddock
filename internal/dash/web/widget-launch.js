(function () {
  'use strict';
  var go = document.getElementById('go');
  var blocked = document.getElementById('blocked');
  function open() {
    var w = window.open('/widget', 'paddock-widget',
      'popup=yes,width=340,height=460,left=' + Math.max(0, screen.availWidth - 340 - 16) +
      ',top=' + Math.max(0, screen.availHeight - 460 - 16) + ',resizable=yes');
    if (!w) { blocked.hidden = false; return; }
    blocked.hidden = true;
    try { w.focus(); } catch (e) { /* ignore */ }
  }
  go.addEventListener('click', open);
  go.focus();
})();
