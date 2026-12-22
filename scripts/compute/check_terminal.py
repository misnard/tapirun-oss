"""Exercise the local terminal against a dedicated, empty Compute organization."""

import argparse
import hashlib
import os
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from ios_replay.config import token
from ios_replay.sdk import VM, Client, Command, ReplayError


def check(page, port, dest, observe):
    url = f"http://127.0.0.1:{port}"
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("dialog", lambda dialog: dialog.accept())
    page.set_default_timeout(12000)

    def layout(width, name):
        page.set_viewport_size({"width": width, "height": 920})
        page.evaluate("document.fonts.ready")
        page.evaluate("window.scrollTo({top:0, behavior:'instant'})")
        if name == "running":
            expect(page.locator(".vm-cancel")).to_be_in_viewport()
            expect(page.locator(".lease-select")).to_contain_text("En activité")
            if width >= 1000:
                assert page.locator(".lease-select").bounding_box()["width"] >= 210
        page.screenshot(path=dest / f"{name}-{width}.png", full_page=True)
        assert page.evaluate("document.body.scrollWidth <= innerWidth"), name

    def login():
        page.goto(url + "/#console")
        page.locator("[name=token]").fill(token())
        page.get_by_text("Se connecter").click()

    def run(command):
        box = page.get_by_label("Commande Linux")
        box.fill(command)
        page.get_by_role("button", name="Exécuter").click()
        expect(box).to_have_value("")

    with Client(url=url) as client:
        assert client.request("GET", "sessions")["sessions"] == [], (
            "Use a separate, idle organization"
        )
        login()
        if observe:
            expect(page.locator(".chooser")).to_be_visible()
            print("READY, run demo.py --observe-seconds 4 on the Linux client", flush=True)
            log = page.get_by_role("log")
            previous = ""
            for iteration in range(1, 3):
                if previous:
                    expect(page.locator(".lease-info .sid")).not_to_contain_text(
                        previous, timeout=30000
                    )
                expect(log).to_contain_text("2/5 passed", timeout=60000)
                expect(log).to_contain_text("expected=37 actual=36")
                expect(page.locator(".vm-resources")).to_contain_text("2 vCPU")
                expect(page.locator(".vm-resources")).to_contain_text("Temps restant")
                sid = page.locator(".lease-info .sid").text_content()[:32]
                assert sid and sid != previous
                previous = sid
                layout(1440, f"red-{iteration}")
                expect(log).to_contain_text("5/5 passed", timeout=15000)
                expect(page.locator(".vm-result")).to_have_text("Code 0")
                layout(1440, f"green-{iteration}")
                print(f"Observed red and green on VM {iteration}", flush=True)
            expect(page.get_by_text("Aucune session active.")).to_be_visible(timeout=15000)
            expect(log).not_to_be_attached()
            assert not errors, errors
            return
        page.locator(".chooser select").first.select_option("vm")
        layout(390, "reservation")
        with page.expect_response(
            lambda r: r.url.endswith("/v1/sessions") and r.request.method == "POST"
        ) as issued:
            page.locator(".chooser button").click()
        lease = issued.value.json()
        assert lease["provider"] == "vm"
        sid = lease["id"]
        vm = VM(client, sid)
        released = False
        try:
            log = page.get_by_role("log")
            expect(log).to_be_visible()
            expect(page.locator(".vm-resources")).to_contain_text("2 vCPU")
            expect(page.locator(".vm-resources")).to_contain_text("Temps restant")
            layout(1440, "ready")
            job = vm.start(
                Command(
                    argv=[
                        "sh",
                        "-c",
                        "printf 'Étape %s sur 2\\n' 1; sleep 1; printf 'Compilation %s\\n' active; sleep 90",
                    ]
                )
            )
            expect(log).to_contain_text("Étape 1 sur 2")
            expect(log).to_contain_text("Compilation active")
            expect(page.get_by_text("Interrompre", exact=True)).to_be_visible()
            for width in (1440, 390, 320):
                layout(width, "running")
            page.get_by_text("Déconnexion").click()
            expect(page.locator("[name=token]")).to_have_value("")
            assert page.evaluate("localStorage.length + sessionStorage.length") == 0
            login()
            expect(log).to_contain_text("Compilation active")
            page.get_by_text("Interrompre", exact=True).click()
            expect(page.locator(".vm-result")).to_have_text("Interrompue")
            assert vm.wait(job["id"]).cancelled
            run("printf 'reprise-%s\\n' $(id -un); uname -m")
            expect(log).to_contain_text("reprise-worker")
            expect(log).to_contain_text("aarch64")
            expect(page.locator(".vm-result")).to_have_text("Code 0")
            for width in (1440, 390, 320):
                layout(width, "resumed")
            page.get_by_text("Transférer un fichier", exact=True).click()
            data = bytes(range(256)) * 105
            page.get_by_label("Fichier à envoyer").set_input_files(
                {"name": "test.bin", "mimeType": "application/octet-stream", "buffer": data}
            )
            page.get_by_role("button", name="Envoyer", exact=True).click()
            expect(page.locator(".vm-receipt")).to_contain_text(hashlib.sha256(data).hexdigest())
            page.get_by_text("Instantané privé", exact=True).click()
            page.get_by_role("button", name="Sauvegarder").click()
            expect(page.get_by_role("button", name="Restaurer")).to_be_enabled()
            run("rm test.bin; echo effacé")
            expect(log).to_contain_text("effacé\neffacé", use_inner_text=True)
            assert vm.run(["test", "!", "-e", "test.bin"]).code == 0
            page.get_by_role("button", name="Restaurer").click()
            with page.expect_download() as downloaded:
                page.get_by_role("button", name="Télécharger").click()
            assert downloaded.value.path().read_bytes() == data
            layout(390, "files")
            page.get_by_text("Libérer", exact=True).click()
            expect(page.get_by_text("Aucune session active.")).to_be_visible()
            expect(log).not_to_be_attached()
            try:
                vm.status()
            except ReplayError as exc:
                assert exc.status == 404
            else:
                raise AssertionError("Released handle still usable")
            released = True
            assert not errors, errors
            print(
                "Created, observed, reconnected, interrupted, resumed, restored, verified SHA-256, released, denied stale handle."
            )
        finally:
            if not released:
                layout(1280, "failure")
                print(page.get_by_role("alert").all_text_contents())
                if sid in {s["id"] for s in client.request("GET", "sessions")["sessions"]}:
                    client.destroy(sid)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--observe", action="store_true", help="watch the two Linux demo runs")
    args = parser.parse_args()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel="chrome")
        try:
            check(browser.new_page(reduced_motion="reduce"), args.port, args.output, args.observe)
        finally:
            browser.close()
