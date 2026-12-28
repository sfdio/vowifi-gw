'use strict';

// Pure static SVG assets copied from the approved VoWiFi Gateway UI prototype.
// No external or API-derived strings are ever interpolated into SVG markup.
window.VGW_ICONS = (function () {
  let svgSeq = 0;

  const paths = {
    moon: 'M20.8 13.4A9.4 9.4 0 0 1 10.6 3.2 9.4 9.4 0 1 0 20.8 13.4Z',
    sun: 'M16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5M17.5 17.5l1.5 1.5M5 19l1.5-1.5M17.5 6.5L19 5',
    menu: 'M3 5h18M3 12h18M3 19h18',
    down: 'M6 9l6 6 6-6',
    right: 'M9 5l7 7-7 7',
    arrow: 'M4 12h16m-6-6 6 6-6 6',
    refresh: 'M21 10a9 9 0 0 0-15-5L3 8m0-6v6h6m-6 6a9 9 0 0 0 15 5l3-3m0 6v-6h-6',
    search: 'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 1 1 15 0m-2 5.5 5 5',
    grid: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
    list: 'M3 5h.5M8 5h13M3 12h.5M8 12h13M3 19h.5M8 19h13',
    test: 'M9 3h6m-5 0v7L4 19a1.5 1.5 0 0 0 1.3 2h13.4a1.5 1.5 0 0 0 1.3-2l-6-9V3M8 14h8',
    plug: 'M7 6V2m10 4V2M4 6h16v3a8 8 0 0 1-16 0V6Zm8 11v5',
    unplug: 'm3 21 3.2-3.2M21 3l-3.2 3.2M3.5 15.1l5.4-5.4 5.4 5.4-5.4 5.4a3.8 3.8 0 0 1-5.4-5.4ZM20.5 8.9l-4.4 4.4-5.4-5.4 4.4-4.4a3.8 3.8 0 0 1 5.4 5.4ZM2 6l2 1M7 2l1 2M17 20l1 2M20 16l2 1',
    msg: 'M4 4h16q1 0 1 2v10q0 2-2 2H9l-5 3V18q-1 0-1-2V6q0-2 1-2ZM7 9h10M7 13h6',
    phone: 'M6 3H4c-1 0-2 1-1.8 2.3C3.4 14 10 20.6 18.7 21.8c1.3.2 2.3-.8 2.3-1.8v-3a1.5 1.5 0 0 0-1-1.4l-4.3-1.4a1.4 1.4 0 0 0-1.5.4l-1.4 1.5a16.6 16.6 0 0 1-5-5l1.6-1.6a1.4 1.4 0 0 0 .4-1.4L8.2 4A2 2 0 0 0 6 3Z',
    sim: 'M5 3h10l5 5v12q0 1-1 1H5q-1 0-1-1V4q0-1 1-1ZM8 11h8v6H8zM12 11v6',
    chip: 'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3',
    signal: 'M4 20v-3m5 3v-8m5 8V8m5 12V4',
    globe: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0ZM2 12h20M12 2a16 16 0 0 1 0 20 16 16 0 0 1 0-20Z',
    clock: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM12 7v5l3 2',
    check: 'm5 12 4.5 4.5L19 7',
    close: 'M6 6l12 12M18 6 6 18',
    ok: 'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0Zm-13 0 3 3 5-6',
    history: 'M3 11a9 9 0 1 1 1 5M3 5v6h6M12 7v5l3 2',
    layers: 'm2 7 10-5 10 5-10 5L2 7Zm0 5 10 5 10-5M2 17l10 5 10-5',
    swap: 'M3 7h18l-4-4M21 17H3l4 4',
    empty: 'M6 4h12l4 10v5a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1v-5L6 4Zm-4 10h6l2 2h4l2-2h6',
    shield: 'M12 2 4 5v6c0 5 3 8 8 11 5-3 8-6 8-11V5l-8-3Zm-4 9 3 3 5-5',
    warn: 'M12 9v4m0 4h.01M10.3 3.9 1.8 18.4A2 2 0 0 0 3.5 21h17a2 2 0 0 0 1.7-2.6L13.7 3.9a2 2 0 0 0-3.4 0Z',
    logout: 'M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4m7 14 5-5-5-5m5 5H9'
  };

  function toNode(svgMarkup) {
    const tpl = document.createElement('template');
    tpl.innerHTML = svgMarkup.trim();
    return tpl.content.firstElementChild;
  }

  function brandLogo() {
    const id = 'vgwLogoGrad' + (++svgSeq);
    return toNode(
      '<svg viewBox="0 0 40 40" fill="none" width="37" height="37" aria-hidden="true">' +
      '<defs><linearGradient id="' + id + '" x1="0" x2=".8" y2="1">' +
      '<stop stop-color="#4b95ff"/><stop offset="1" stop-color="#174bf2"/></linearGradient></defs>' +
      '<rect width="40" height="40" rx="12" fill="url(#' + id + ')"/>' +
      '<path d="M7.6 14.1q12.4-10.5 24.8 0M12.1 19.2q7.9-6.9 15.8 0M16.5 24.4q3.5-3 7 0" stroke="white" stroke-width="3" stroke-linecap="round"/>' +
      '<circle cx="20" cy="29.8" r="2" fill="#fff"/></svg>'
    );
  }

  function icon(name) {
    const d = paths[name] || paths.shield;
    return toNode(
      '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' +
      '<path d="' + d + '"/></svg>'
    );
  }

  function reader(ledTone) {
    const k = 'r' + (++svgSeq);
    const palette = {
      ready: '#27d9a3',
      idle: '#ffbd3f',
      chip: '#9374ff',
      empty: '#6c9cff',
      off: '#98a6ba',
      err: '#ef4444'
    };
    const led = palette[ledTone] || palette.off;
    return toNode(
      '<svg class="reader" viewBox="0 0 86 72" fill="none" aria-hidden="true">' +
      '<defs>' +
      '<linearGradient id="' + k + 'a" x2=".83" y2=".86"><stop stop-color="#ffffff"/><stop offset=".56" stop-color="#edf1f9"/><stop offset="1" stop-color="#c6cedd"/></linearGradient>' +
      '<linearGradient id="' + k + 'b"><stop stop-color="#919db2"/><stop offset=".32" stop-color="#c3cddd"/><stop offset=".48" stop-color="#8592aa"/><stop offset="1" stop-color="#94a0b7"/></linearGradient>' +
      '<filter id="' + k + 's" x="-20%" y="-60%" width="150%" height="220%"><feGaussianBlur stdDeviation="3"/></filter>' +
      '</defs>' +
      '<path filter="url(#' + k + 's)" d="m9 49 35-20 35 12-34 23Z" fill="#122951" opacity=".23"/>' +
      '<path d="M60 20 78 9" stroke="#8491a9" stroke-width="4" stroke-linecap="round"/>' +
      '<path d="M60 19 77 8" stroke="#c1cbdb" stroke-width="1.5" stroke-linecap="round"/>' +
      '<path d="M6 37v8q0 4 6 6L39 62q5 2 10-1l28-18q4-3 3-8v-5L40 40Z" fill="url(#' + k + 'b)" stroke="#8794ad" stroke-width=".9"/>' +
      '<path d="M6 38v4q2 5 7 6l26 11q6 2 11-1l28-18 2-5" stroke="#76849d" stroke-width="1.3"/>' +
      '<path d="M8 34 39 14q5-3 11-1l26 11q7 4 2 10L48 54q-4 2-9 0L10 42q-7-3-2-8Z" fill="url(#' + k + 'a)" stroke="#9cabc1" stroke-width="1.1"/>' +
      '<path d="M9 35 40 15q4-2 9-1l25 10" stroke="white" stroke-width="2"/>' +
      '<path d="M13 43.8 37.5 54v4L13 47.8Z" fill="#3f4c66"/>' +
      '<path d="M32 31 44 23l13 5-13 9-12-5Z" fill="#dfe6f2" stroke="#a4b0c7" stroke-width="1.1"/>' +
      '<path d="m37 30 5 2 7-5m-8 7 4-3 5 2" stroke="#a6b4cc" stroke-width="1.2"/>' +
      '<path d="M49 44 56 39.5" stroke="#8996ab" stroke-width="4" stroke-linecap="round"/>' +
      '<path d="M49 44 56 39.5" stroke="' + led + '" stroke-width="2.7" stroke-linecap="round"/>' +
      '</svg>'
    );
  }

  function chip(silver) {
    const k = 's' + (++svgSeq);
    const stops = silver
      ? '<stop stop-color="#c9c3ed"/><stop offset=".42" stop-color="#f5f3ff"/><stop offset="1" stop-color="#a9a3da"/>'
      : '<stop stop-color="#f9d382"/><stop offset=".43" stop-color="#fff3c9"/><stop offset="1" stop-color="#d5a353"/>';
    const stroke = silver ? '#7162ae' : '#92692a';
    return toNode(
      '<svg class="chip" viewBox="0 0 40 32" aria-hidden="true">' +
      '<defs><linearGradient id="' + k + '" x1="0" x2="1" y1="0" y2="1">' + stops + '</linearGradient></defs>' +
      '<rect x="1" y="1" width="38" height="30" rx="6" fill="url(#' + k + ')" stroke="#ffffff7a"/>' +
      '<path d="M1 10h9l4 4v6l-4 3H1m11 8V21m0-9V1m27 9H29l-4 4v6l4 3h10M27 31v-9m0-10V1M14 14l3-4h5l3 4m-11 6 3 3h5l3-3M1 16h13m11 0h14" fill="none" stroke="' + stroke + '" stroke-opacity=".65" stroke-width=".95"/>' +
      '</svg>'
    );
  }

  function art(alt) {
    let lines = '';
    for (let n = 0; n < 37; n++) {
      const p = alt
        ? 'M' + (55 + n * 3) + ' 172 C 227 ' + (130 - n * 2) + ', 235 ' + (60 - n * 3) + ', 375 ' + (108 - n * 4)
        : 'M' + (40 + n * 5) + ' 178 C ' + (234 + n * 2.5) + ' ' + (164 - n * 2.9) + ', ' + (163 + n * 2.9) + ' ' + (6 + n * 1.3) + ', 370 ' + (-22 + n * 4);
      lines += '<path d="' + p + '"/>';
    }
    return toNode(
      '<svg class="art" viewBox="0 0 340 155" preserveAspectRatio="none" fill="none" stroke="#fff" stroke-width=".73" stroke-opacity=".28" aria-hidden="true">' +
      lines + '</svg>'
    );
  }

  return { brandLogo: brandLogo, icon: icon, reader: reader, chip: chip, art: art };
})();
