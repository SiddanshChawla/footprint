// Ground truth: the pixel load should be labeled ext-injected. The request is
// issued by the page's renderer for a DOM node the extension inserted.
(() => {
  if (location.hostname === "gt.cnstest.test") return;
  const img = document.createElement("img");
  img.width = 1;
  img.height = 1;
  img.alt = "";
  img.style.display = "none";
  img.src = "https://gt.cnstest.test/pixel.gif?" + new URLSearchParams({ src: "inj", r: location.hostname });
  (document.body || document.documentElement).appendChild(img);
})();
