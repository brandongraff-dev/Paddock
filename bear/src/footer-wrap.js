/* mountBearFooter(containerEl, { src, plate?, caption?, auto? }) -> { bite(), destroy() }
   containerEl needs a height (see footer.css: .bear-footer__strip). */
function mountBearFooter(el, o) {
  o = o || {};
  return mountBearScene(el, { src: o.src, plate: o.plate, caption: o.caption, auto: o.auto, mode: 'footer', focusX: o.focusX });
}
root.mountBearFooter = mountBearFooter;
if (typeof module !== 'undefined' && module.exports) module.exports = { mountBearFooter: mountBearFooter };
