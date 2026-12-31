"""Optional local Chromium smoke test; no real samples or models are loaded."""
import importlib
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch
from playwright.sync_api import sync_playwright
import joblib
import uvicorn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from test_container_smoke import Model, Vectorizer
from test_astro_ui import seed

def main():
    output = Path(sys.argv[1]).resolve()
    output.mkdir(parents=True, exist_ok=True)
    old = Path.cwd()
    with tempfile.TemporaryDirectory() as temp:
        os.chdir(temp)
        try:
            Path("static").mkdir()
            shutil.copytree(ROOT/"templates", "templates")
            Path("yara_rules").mkdir()
            with patch.object(joblib,"load",side_effect=[Model(),Vectorizer()]):
                app=importlib.import_module("run")
            seed(app,demo=True)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0))
                port=sock.getsockname()[1]
                sock.listen()
                server=uvicorn.Server(uvicorn.Config(app.app,log_level="warning"))
                thread=threading.Thread(target=server.run,kwargs={"sockets":[sock]},daemon=True)
                thread.start()
                try:
                    for _ in range(100):
                        if server.started:break
                        time.sleep(.1)
                    assert server.started
                    with sync_playwright() as p:
                        options={"headless":True,"args":["--no-sandbox","--disable-dev-shm-usage"]}
                        if os.environ.get("SHELLSWEEP_CHROMIUM"):options["executable_path"]=os.environ["SHELLSWEEP_CHROMIUM"]
                        browser=p.chromium.launch(**options)
                        errors=[]
                        page=browser.new_page(viewport={"width":1440,"height":1140},device_scale_factor=1)
                        page.on("pageerror",lambda error:errors.append(str(error)))
                        # Prevent unexpected network access; all data and assets must come from this local server.
                        base=f"http://127.0.0.1:{port}"
                        page.route("**/*",lambda route:route.continue_() if route.request.url.startswith(base+"/") else route.abort())
                        page.goto(base+"/ui/")
                        page.get_by_text("Connected",exact=False).wait_for()
                        assert page.locator("#metric-scanned").inner_text()=="1,248"
                        assert page.locator("#metric-detected").inner_text()=="38"
                        assert page.locator("#metric-candidates").inner_text()=="84"
                        assert page.locator("#metric-agents").inner_text()=="4"
                        assert page.locator("#findings tr").count()==5
                        assert page.locator("#agents tr").count()==4
                        page.locator("#findings-search").fill("not-a-match")
                        assert page.get_by_text("No matching entries.").count()==1
                        page.locator("#findings-search").fill("")
                        assert page.locator("#findings tr").count()==5
                        page.locator("#agents-search").fill("lab-node-01")
                        assert page.locator("#agents tr").count()==1
                        page.locator("#agents-search").fill("")
                        assert page.locator("#agents tr").count()==4
                        page.evaluate("window.scrollTo({top:0,behavior:'instant'})")
                        page.screenshot(path=str(output/"shellsweep-desktop.png"))
                        page.screenshot(path=str(output/"shellsweep-desktop-full.png"),full_page=True)
                        page.locator("#theme").click()
                        assert page.locator("html").get_attribute("data-theme")=="light"
                        page.reload()
                        page.get_by_text("Connected",exact=False).wait_for()
                        assert page.locator("html").get_attribute("data-theme")=="light"
                        page.screenshot(path=str(output/"shellsweep-light.png"))
                        page.locator("#theme").click()
                        page.locator("#refresh").click()
                        page.get_by_text("Connected",exact=False).wait_for()
                        assert page.locator("#metric-scanned").inner_text()=="1,248"
                        page.set_viewport_size({"width":390,"height":844})
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                        page.screenshot(path=str(output/"shellsweep-mobile.png"))
                        page.screenshot(path=str(output/"shellsweep-mobile-full.png"),full_page=True)
                        assert not errors, errors
                        browser.close()
                    print("Desktop/mobile browser smoke passed: actual app APIs, filters, dark/light persistence, refresh, no horizontal overflow or page errors.")
                finally:
                    server.should_exit=True
                    thread.join(10)
                    app.DB_POOL.close()
        finally:
            os.chdir(old)

if __name__=="__main__":
    main()
