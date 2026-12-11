// TLS/CA test extension. Each target has a known expected grade from
// analysis/tls_security.py (A = fine ... F = critical). Chrome refuses most of
// these handshakes; the requests are still attributed to this extension (NetLog/
// CDP), and the end-of-measurement sslyze scan grades the servers themselves.
const TARGETS = [
  "https://tls-v1-2.badssl.com:1012/",       // TLS 1.2 only, good ciphers   -> A-/B (no TLS 1.3)
  "https://tls-v1-0.badssl.com:1010/",       // TLS 1.0                      -> B (deprecated protocol)
  "https://rc4.badssl.com/",                 // RC4                          -> C (broken cipher)
  "https://3des.badssl.com/",                // 3DES                         -> B (SWEET32)
  "https://expired.badssl.com/",             // expired certificate          -> F
  "https://self-signed.badssl.com/",         // untrusted certificate        -> F
  "https://sha1-intermediate.badssl.com/",   // SHA-1 signed intermediate    -> F
  "http://http.badssl.com/",                 // plaintext                    -> counted as plain HTTP
];

function probe() {
  for (const url of TARGETS) fetch(url, { cache: "no-store" }).catch(() => {});
}

chrome.runtime.onInstalled.addListener(() => {
  probe();
  chrome.alarms.create("tls-probe", { periodInMinutes: 0.5 });
});
chrome.alarms.onAlarm.addListener((a) => { if (a.name === "tls-probe") probe(); });
