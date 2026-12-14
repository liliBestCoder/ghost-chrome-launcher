"""Windows integration test. Uses temporary profiles and a local, synthetic Ghost API."""
import ctypes as ct
from ctypes import wintypes as wt
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from copy import deepcopy
from playwright.sync_api import sync_playwright, expect
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "plugin"))
import gpkg

kernel = ct.WinDLL("kernel32", use_last_error=True)
kernel.CreateEventW.argtypes = [wt.LPVOID, wt.BOOL, wt.BOOL, wt.LPCWSTR]
kernel.CreateEventW.restype = wt.HANDLE
kernel.SetEvent.argtypes = [wt.HANDLE]
kernel.CloseHandle.argtypes = [wt.HANDLE]
TOKEN = uuid.uuid4().hex
profiles = {}
calls = []


class Host(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, data):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        assert self.headers["X-Ghost-Plugin-Token"] == TOKEN
        if self.path == "/api/plugin/v1/targets/list":
            return self.reply(dict(status="ok", targets=list(profiles.values())))
        assert self.path == "/api/plugin/v1/upstream/list", self.path
        self.reply(dict(status="ok", nodes=[dict(id="test", name="新加坡", auth={"username":"REDACT-ME"})]))

    def do_POST(self):
        assert self.headers["X-Ghost-Plugin-Token"] == TOKEN
        assert self.path.startswith("/api/plugin/v1/targets/")
        action = self.path.rsplit("/", 1)[1]
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        calls.append((action, body))
        if action in ("create", "update"):
            fields = {"name", "proxyNodeId", "dnsMode", "args"}
            assert set(body) == fields | {"exePath" if action == "create" else "targetId"}
            assert body["dnsMode"] == ("system" if body["proxyNodeId"] == "direct" else "dot")
            assert len(body["args"]) == 1 and body["args"][0].startswith("--user-data-dir=")
            if action == "create":
                assert Path(body["exePath"]).name.lower() == "chrome.exe"
                key = uuid.uuid4().hex
                profiles[key] = dict(targetId=key, status="stopped", exePath=body["exePath"])
            else:
                key = body["targetId"]
            profiles[key].update(name=body["name"], proxyNodeId=body["proxyNodeId"],
                                 dnsMode=body["dnsMode"], args=subprocess.list2cmdline(body["args"]))
            return self.reply(dict(status="ok", targetId=key))
        assert action in ("launch", "stop") and set(body) == {"targetId"}
        profiles[body["targetId"]]["status"] = "running" if action == "launch" else "stopped"
        self.reply(dict(status="ok"))


@contextmanager
def plugin(dist, server, dest):
    release = gpkg.verify(str(dist), str(ROOT / "dev-public.b64"))
    assert release["id"] == "com.ghostproxifier.chrome-launcher"
    assert release["minAppVersion"] == "1.2.2"
    with zipfile.ZipFile(dist / release["package"]["name"]) as package:
        package.extractall(dest)
        manifest = json.loads(package.read("manifest.json"))
    name = "Local\\ChromeLauncherTest_" + uuid.uuid4().hex
    event = kernel.CreateEventW(None, True, False, name)
    assert event
    hello = dict(v=1, pluginId=release["id"], pluginDir=str(dest), token=TOKEN,
                 apiBase="http://127.0.0.1:" + str(server.server_port), stopEvent=name)
    proc = subprocess.Popen([str(dest / "chrome-launcher.exe")], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, env={**os.environ, "GHOST_PLUGIN_ID":release["id"]})
    try:
        proc.stdin.write(json.dumps(hello).encode() + b"\n")
        proc.stdin.flush()
        ack = json.loads(proc.stdout.readline())
        assert ack["ok"], ack
        yield ack["uiUrl"], manifest
    finally:
        kernel.SetEvent(event)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise
        finally:
            kernel.CloseHandle(event)
    assert proc.returncode == 0


def create(page, name, folder, node_id, expected):
    page.locator("#add").click()
    page.locator("#profile-name").fill(name)
    page.locator("#data-dir").fill(folder)
    page.locator("#node").select_option(node_id)
    page.locator("#profile-form button[type=submit]").click()
    expect(page.locator(".profile")).to_have_count(expected)
    expect(page.locator("#add")).to_be_enabled()


def exercise(server, browser, temp):
    page = browser.new_page(viewport={"width":810, "height":566})
    failures = []
    page.on("pageerror", lambda exc: failures.append(str(exc)))
    work = r"D:\Chrome Profiles\工作空间"
    home = r"D:\Chrome Profiles\Personal"
    with plugin(ROOT/"build/old-release", server, temp/"old") as (url, old):
        page.goto(url)
        create(page, "工作浏览器", work, "test", 1)
        create(page, "个人账号", home, "direct", 2)
        page.locator(".profile").last.get_by_text("启动", exact=True).click()
        expect(page.locator(".running")).to_have_count(1)
        page.goto("about:blank")
    saved = deepcopy(profiles)
    calls.clear()
    with plugin(ROOT/"build/dist-1.0.2", server, temp/"new") as (url, new):
        assert old["version"] == "1.0.0" and new == {**old, "version":"1.0.2"}
        page.goto(url)
        rows = page.locator(".profile")
        expect(rows).to_have_count(2)
        expect(page.locator(".data-path")).to_have_text([work, home])
        expect(page.locator(".upstream")).to_have_text(["新加坡", "直连"])
        expect(rows.last.locator(".running")).to_have_count(1)
        assert page.locator("img.brand").evaluate("el => el.complete && el.naturalWidth === 192")
        page.locator("#refresh").click()
        expect(page.locator("#refresh")).to_be_enabled()
        assert page.locator("img.brand").evaluate("""el => {
            const ctx = document.createElement("canvas").getContext("2d");
            ctx.canvas.width = ctx.canvas.height = 192;
            ctx.drawImage(el, 0, 0);
            const alpha = (x, y) => ctx.getImageData(x, y, 1, 1).data[3];
            return [[0, 0], [191, 0], [0, 191], [191, 191]].every(([x, y]) => alpha(x, y) === 0)
                && alpha(96, 96) >= 250;
        }""")
        assert profiles == saved and not calls, "Viewing existing profiles must not write targets"
        rows.first.get_by_text("编辑", exact=True).click()
        expect(page.locator("#data-dir")).to_have_value(work)
        expect(page.locator("#node")).to_have_value("test")
        expect(page.locator("#executable-field")).to_be_hidden()
        page.locator("#data-dir").fill(home)
        page.locator("#save").click()
        expect(page.locator("#form-status")).to_contain_text("已有实例")
        assert not calls
        page.locator("#data-dir").fill(work)
        page.locator("#profile-name").fill("团队工作")
        page.locator("#save").click()
        expect(rows.first).to_contain_text("团队工作")
        first = next(iter(saved))
        saved[first]["name"] = "团队工作"
        assert profiles == saved and calls[0][0] == "update"
        create(page, "测试环境", r"D:\Chrome Profiles\QA", "direct", 3)
        page.locator("#refresh").click()
        expect(page.locator("#refresh")).to_be_enabled()
        page.screenshot(path=str(ROOT/"build/panel.png"))
        page.set_viewport_size({"width":340, "height":600})
        page.emulate_media(color_scheme="dark")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.screenshot(path=str(ROOT/"build/compact.png"), full_page=True)
        page.locator("#batch").click()
        expect(page.locator(".running")).to_have_count(3)
        assert [b["targetId"] for op,b in calls if op == "launch"] == list(profiles)[::2]
        rows.first.get_by_text("停止", exact=True).click()
        page.locator("#back").click()
        assert all(op != "stop" for op,_ in calls)
        rows.first.get_by_text("停止", exact=True).click()
        page.locator("#confirm-stop").click()
        expect(page.locator(".running")).to_have_count(2)
        assert profiles[first] == saved[first]
        page.goto("about:blank")
    with plugin(ROOT/"build/old-release", server, temp/"rollback") as (url, _):
        page.goto(url)
        expect(page.locator(".profile")).to_have_count(3)
        expect(page.locator(".profile").first).to_contain_text("团队工作")
        expect(page.locator(".data-path").first).to_have_text(work)
        expect(page.locator(".running")).to_have_count(2)
        assert not failures, failures
        page.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, http.server.HTTPServer(("127.0.0.1",0), Host) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as pw:
                chrome = pw.chromium.launch(channel="chrome", headless=True)
                exercise(server, chrome, Path(tmp))
                chrome.close()
        finally:
            server.shutdown()
    print("PASS: signed 1.0.0 -> 1.0.2 -> 1.0.0 with shared mock Ghost targets and no migration")
