"""Build a Selenium Chrome (for Testing) driver for one measurement run."""
from __future__ import annotations

from pathlib import Path

from selenium import webdriver
from selenium.webdriver.chrome.service import Service

from common.config import load_chrome_install


def chrome_args(
    settings: dict,
    profile_dir: Path,
    netlog_path: Path,
    ext_paths: list[Path],
    mode: str,
    spki_pins: list[str],
    proxy_address: str | None,
) -> list[str]:
    c = settings["chrome"]
    domain = settings["testsite"]["domain"]
    w, h = c["window_size"]
    args = [
        f"--user-data-dir={profile_dir}",
        # Layer 1 of attribution: every URL request with its initiator, plus
        # socket/TLS events. IncludeSensitive adds cookies/auth headers;
        # "Everything" also logs raw bytes and is ~100 MB per run.
        f"--log-net-log={netlog_path}",
        "--net-log-capture-mode=IncludeSensitive",
        "--no-first-run",
        "--no-default-browser-check",
        f"--window-size={w},{h}",
        # Same transport in both modes; QUIC would bypass an HTTP proxy.
        "--disable-quic",
        # Extension activity log (profile/Default/Extension Activity, SQLite).
        # Records content-script injections, extension API calls, and every
        # resource load a content script triggers (blinkRequestResource), which
        # Chrome otherwise attributes to the page's parser. The "testing"
        # switch keeps full arguments (resource type + URL) in activitylog_full.
        "--enable-extension-activity-logging",
        "--enable-extension-activity-log-testing",
        # Trust mitmproxy's CA and the test-site cert for this profile only.
        f"--ignore-certificate-errors-spki-list={','.join(spki_pins)}",
    ]
    if mode == "mitm":
        args += [
            f"--proxy-server=http://{proxy_address}",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        ]
    elif mode == "native":
        port = settings["testsite"]["port"]
        args.append(f"--host-resolver-rules=MAP *.{domain} 127.0.0.1:{port}")
    else:
        raise ValueError(f"unknown mode {mode}")

    if ext_paths:
        joined = ",".join(str(p) for p in ext_paths)
        args += [f"--load-extension={joined}", f"--disable-extensions-except={joined}"]
    if c.get("headless"):
        args.append("--headless=new")
    args += c.get("extra_args", [])
    return args


def build_driver(settings: dict, args: list[str]) -> webdriver.Chrome:
    install = load_chrome_install(settings)
    opts = webdriver.ChromeOptions()
    opts.binary_location = install["chrome"]
    for a in args:
        opts.add_argument(a)
    if settings["chrome"].get("exclude_switches"):
        opts.add_experimental_option("excludeSwitches", settings["chrome"]["exclude_switches"])
    # "eager" returns at DOMContentLoaded so heavy pages don't eat the dwell time.
    opts.page_load_strategy = "eager"
    driver = webdriver.Chrome(options=opts, service=Service(executable_path=install["chromedriver"]))
    driver.set_page_load_timeout(settings["session"]["page_load_timeout_s"])
    return driver


def debugger_address(driver: webdriver.Chrome) -> str:
    return driver.capabilities["goog:chromeOptions"]["debuggerAddress"]
