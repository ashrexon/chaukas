#!/usr/bin/env python3
"""Capture the local Chaukas UI with fake office answers only."""

from __future__ import annotations

import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "screenshots"
PASSWORD = "sample-only-river-2026"
OFFICE = "Sample Office"
DAY = "2026-12-29"


def start_app(binary: Path, data_path: Path, config_home: Path):
    env = os.environ.copy()
    env["XDG_CONFIG_HOME"] = str(config_home)
    process = subprocess.Popen(
        [str(binary), "web", "--no-open", "--data", str(data_path)],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None
    deadline = time.monotonic() + 10
    address = None
    while time.monotonic() < deadline:
        line = process.stdout.readline()
        if not line:
            if process.poll() is not None:
                stderr = process.stderr.read() if process.stderr else ""
                raise RuntimeError(f"Chaukas exited before opening: {stderr}")
            time.sleep(0.05)
            continue
        match = re.search(r"Chaukas is open at (http://127\.0\.0\.1:\d+/)", line)
        if match:
            address = match.group(1)
            break
    if not address:
        stop_app(process)
        raise RuntimeError("Timed out waiting for the local Chaukas address")
    return process, address


def stop_app(process: subprocess.Popen):
    if process.poll() is None:
        process.send_signal(signal.SIGINT)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def start_checkup(page, base: str, language: str, mode: str):
    page.goto(base, wait_until="domcontentloaded")
    set_language(page, language)
    page.locator('input[name="office"]').fill(OFFICE)
    page.locator('input[name="day"]').fill(DAY)
    page.locator(f'input[name="mode"][value="{mode}"]').check()
    page.locator('input[name="passphrase"]').fill(PASSWORD)
    page.locator('input[name="passphrase_again"]').fill(PASSWORD)
    page.locator('form[action="/start"] button[type="submit"]').click()
    page.wait_for_url(re.compile(r"/question$"))


def set_language(page, language: str):
    if language == "hi":
        page.locator('button[name="language"][value="hi"]').click()


def capture_full(page, base: str, language: str, language_dir: Path):
    start_checkup(page, base, language, "full")
    for number in range(1, 46):
        page.wait_for_selector(".question-panel h1")
        control = page.locator(".question-panel .eyebrow").inner_text().strip()
        if number == 3:
            page.locator("details.evidence summary").click()
        page.screenshot(path=language_dir / f"question-{number:02d}-{control}.png", full_page=True)
        if number == 3:
            page.screenshot(path=language_dir / "evidence-full-NES.1.png", full_page=True)
        answer = "no" if number == 1 else "partly" if number == 2 else "dont_know" if number == 3 else "yes"
        page.locator(f'input[name="answer"][value="{answer}"]').check()
        if number == 4:
            page.locator("details.evidence summary").click()
            date = page.locator('input[name="evidence_date"]')
            if date.count():
                date.fill("2026-12-15")
        page.locator('form[action="/answer"] button[type="submit"]').click()
    page.wait_for_url(re.compile(r"/result$"))
    page.screenshot(path=language_dir / "full-result.png", full_page=True)


def capture_quick(page, base: str, language: str, language_dir: Path):
    start_checkup(page, base, language, "quick")
    for number in range(1, 16):
        control = page.locator(".question-panel .eyebrow").inner_text().strip()
        if number == 2:
            page.locator("details.evidence summary").click()
        page.screenshot(path=language_dir / f"quick-question-{number:02d}-{control}.png", full_page=True)
        if number == 2:
            page.screenshot(path=language_dir / "evidence-quick-NES.1.png", full_page=True)
        answer = "no" if number == 1 else "partly" if number == 2 else "dont_know" if number == 3 else "yes"
        page.locator(f'input[name="answer"][value="{answer}"]').check()
        page.locator('form[action="/answer"] button[type="submit"]').click()
    page.wait_for_url(re.compile(r"/result$"))
    details = page.locator("details.uncovered")
    if details.count():
        details.locator("summary").click()
    page.screenshot(path=language_dir / "quick-result.png", full_page=True)


def capture_saved_and_resume(binary: Path, language: str, language_dir: Path, work: Path):
    data_path = work / f"saved-{language}.enc"
    process, base = start_app(binary, data_path, work / f"config-save-{language}")
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1365, "height": 1000}, device_scale_factor=1)
            start_checkup(page, base, language, "quick")
            page.locator('input[name="answer"][value="no"]').check()
            page.locator('form[action="/answer"] button[type="submit"]').click()
            page.locator('button[formaction="/pause"]').click()
            page.wait_for_url(re.compile(r"/pause$"))
            page.screenshot(path=language_dir / "saved.png", full_page=True)
            browser.close()
    finally:
        stop_app(process)

    process, base = start_app(binary, data_path, work / f"config-resume-{language}")
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1365, "height": 1000}, device_scale_factor=1)
            page.goto(base, wait_until="domcontentloaded")
            set_language(page, language)
            page.screenshot(path=language_dir / "resume.png", full_page=True)
            browser.close()
    finally:
        stop_app(process)


def main():
    binary = Path(os.environ.get("CHAUKAS_BIN", ROOT / "dist" / "chaukas")).resolve()
    if not binary.is_file():
        raise SystemExit(f"Build Chaukas first or set CHAUKAS_BIN: {binary}")
    with tempfile.TemporaryDirectory(prefix="chaukas-screenshots-") as temp:
        work = Path(temp)
        for language in ("en", "hi"):
            language_dir = OUTPUT / language
            language_dir.mkdir(parents=True, exist_ok=True)
            data_path = work / f"full-{language}.enc"
            process, base = start_app(binary, data_path, work / f"config-{language}")
            try:
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(headless=True)
                    page = browser.new_page(viewport={"width": 1365, "height": 1000}, device_scale_factor=1)
                    page.goto(base, wait_until="domcontentloaded")
                    set_language(page, language)
                    page.screenshot(path=language_dir / "home.png", full_page=True)
                    capture_full(page, base, language, language_dir)
                    browser.close()
            finally:
                stop_app(process)

            process, base = start_app(binary, work / f"quick-{language}.enc", work / f"config-quick-{language}")
            try:
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(headless=True)
                    page = browser.new_page(viewport={"width": 1365, "height": 1000}, device_scale_factor=1)
                    capture_quick(page, base, language, language_dir)
                    browser.close()
            finally:
                stop_app(process)
            capture_saved_and_resume(binary, language, language_dir, work)
    print(f"Captured 67 screens in English and 67 in Hindi under {OUTPUT}")


if __name__ == "__main__":
    main()
