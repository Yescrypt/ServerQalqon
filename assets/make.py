#!/usr/bin/env python3
"""Rebuild the README images with Chromium and FFmpeg.

The layout in readme.css uses guardian.webp as the shared background.
Messages use example data and the bot's texts from locales/. Output goes to
en/ and uz/. Install Noto Sans, Noto Color Emoji and Fira Code before rendering.
"""
import os, subprocess, tempfile, tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
LOGO = open(f"{HERE}/logo.svg").read()
BASE = Path(HERE).as_uri() + "/"


def texts(lang):
    """The texts of the bot, filled like the bot fills them, so the pictures never differ from it."""
    with open(f"{HERE}/../locales/{lang}.toml", "rb") as f:
        return tomllib.load(f)


def fill(text, **values):
    for name, value in values.items():
        text = text.replace("{" + name + "}", str(value))
    return text


class Pictures:
    """Everything that is different in the two languages."""

    def __init__(self, lang):
        self.lang, self.all = lang, texts(lang)
        self.bot, self.scan = self.all["bot"], self.all["scan"]
        b, ip, server, at = self.bot, "203.0.113.5", "server-1", "2027-01-08 03:12"
        about = fill(b["ip_button"], ip=ip)
        quote = lambda key, text: f"<b>{b[key]}</b>\n<blockquote>{text}</blockquote>"
        updates = fill(self.scan["title_os_security_updates"], current=63)
        self.report = message("\n\n".join([fill(b["report_title"], icon="🟡", server=server, bar="▰" * 9 + "▱", score=90),
            fill(b["report_jobs"], projects=6, jobs=2), f"🟡 1. {updates}\n🟡 2. {self.scan['title_ssh_passwords']}",
            fill(b["report_time"], time="2027-01-08 09:00")]))
        self.login = message(fill(b["login_danger"], server=server, count=214, user="root", ip=ip, method=b["login_password"], time=at), [about])
        self.card = message("\n".join([fill(b["ip_title"], ip=ip), ""] + [fill(b["ip_" + key], value=value) for key, value in (
            ("country", "🇳🇱 NL"), ("city", "Amsterdam"), ("provider", "EXAMPLE-NET"), ("network", "EXAMPLE (203.0.113.0/24)"),
            ("abuse", "<code>abuse@example.net</code>"))] + ["", fill(b["ip_here"], logins=1, failed=214)]), [b["button_block"]], [b["button_allow"]])
        self.block = message(fill(b["block_sure"], ip=ip), [b["button_block_hour"], b["button_block_day"], b["button_block_week"]])
        self.blocked = message(fill(b["block_done_block"], ip=ip, until="2027-01-09 03:14").split("\n\n")[0], [fill(b["button_unblock"], ip=ip)])
        self.package = message("\n\n".join([f"🔴 <b>{b['urgency_red']}</b>\n" + fill(b["title_package_red"], project="shop-api", subject="next"),
            f"<b>{b['may_happen']}</b> {self.all['impact']['command']}", f"<b>{b['attacks']}</b> {b['attacks_now']}",
            quote("solution", fill(b["update_to"], subject="next", current="15.0.0", target="15.0.5")),
            f"<b>{b['break_risk']}</b> {b['break_low']}"]), [b["button_commands"], b["button_done"]], [b["button_snooze"], b["button_ignore"]])
        port = lambda key, number, name: fill(b["port_" + key], port=number, proto="tcp", name=name)
        self.ports = message("\n".join([b["ports"], "", b["ports_public"], port("process", 22, "sshd"), port("process", 443, "nginx"),
            port("container", 5432, "shop-db"), "", b["ports_local"], port("process", 3306, "mysqld"), port("process", 6379, "redis-server")]))


def message(text, *rows):
    text = text.replace("</blockquote>\n", "</blockquote>")  # the end of a quote is the end of its line
    return f'<div><div class="msg">{text}</div>' + "".join(
        '<div class="row">' + "".join(f'<div class="btn">{b}</div>' for b in row) + "</div>" for row in rows) + "</div>"


def terminal(text):
    return f'<div class="term"><div class="bar"><i></i><i></i><i></i></div><div class="in">{text}</div></div>'


def shot(name, size, body, scale=1):
    with tempfile.TemporaryDirectory() as tmp:
        page = f"{tmp}/p.html"
        with open(page, "w") as f:
            f.write(f'<!doctype html><meta charset="utf-8"><base href="{BASE}"><link rel="stylesheet" href="readme.css">{body}')
        subprocess.run(["chromium", "--headless", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", f"--user-data-dir={tmp}/u",
                        "--default-background-color=00000000",
                        f"--force-device-scale-factor={scale}", f"--window-size={size[0]},{size[1]}", f"--screenshot={name}", page],
                       check=True, capture_output=True)


def banner(name, size, pictures):
    subtitle = {
        "en": "Linux monitoring · Telegram alerts",
        "uz": "Linux nazorati · Telegram xabarlari",
    }[pictures.lang]
    shot(name, size, f"""<div class="banner">
        <div class="brand">ServerQalqon</div>
        <div class="subtitle">{subtitle}</div>
    </div>""")


ART = subprocess.run(["sh", "-c", f"sed -n '/^ART$/d; /ART.$/,/^ART$/p' {HERE}/../install.sh"], capture_output=True, text=True).stdout
MOTTO = subprocess.run(["sed", "-n", r"s/.*'\(Eskirmasin.*\)' \"$RESET\"$/\1/p", f"{HERE}/../install.sh"], capture_output=True, text=True).stdout.strip()
ART = [l for l in ART.splitlines() if "█" in l or "╚" in l]
SQ = "<b class=c>SQ&gt;</b> "
STARS = 46
# The words of install.sh.
STEPS = {
    "en": {"plan": "To be installed: <b>ServerQalqon</b>\nContinue? [y/N]", "yes": "y", "choice": "2",
           "1": ("Downloading and checking", "the signature and the hash are correct"), "2": ("Installing", "ServerQalqon is installed"),
           "3": "Setting up", "ready": "ServerQalqon is ready. Send the code to your bot."},
    "uz": {"plan": "O'rnatiladi: <b>ServerQalqon</b>\nDavom etamizmi? [y/N]", "yes": "ha", "choice": "1",
           "1": ("Yuklab olish va tekshirish", "imzo va hash to'g'ri"), "2": ("O'rnatish", "ServerQalqon o'rnatildi"),
           "3": "Sozlash", "ready": "ServerQalqon tayyor. Kodni botingizga yuboring."},
}


def install(step, pictures):
    """The screen after some steps of the installation."""
    words, text = STEPS[pictures.lang], ""
    for question, answer in (("<b>Tilni tanlang / Choose a language</b>\n  1) O'zbekcha\n  2) English\n1 yoki/or 2:\n", words["choice"]), (f"\n{words['plan']}\n", words["yes"])):
        if step <= 0:
            return text
        text += question + SQ + (answer if step > 1 else "▌") + "\n"
        step -= 2
    for number in ("1", "2"):
        if step <= 0:
            return text
        title, done = words[number]
        text += f"\n<b class=c>[{number}/3]</b> {title}\n" + (f"      <span class=g>✓</span> {done}\n" if step > 3 else f"      <b class=c>{'|/-'[step - 1]}</b> ...\n")
        step -= 4
    if step <= 0:
        return text
    stars = min(STARS, step * 6)
    text += f"\n<b class=c>[3/3]</b> {words['3']}\n{pictures.all['setup']['token']}\n{SQ}{'*' * stars}" + ("▌\n" if stars < STARS else "\n")
    step -= STARS // 6 + 2
    if step > 0:
        text += f"\n<b class=g>✔ {words['ready']}</b>\n"
    return text


def film(name, pictures):
    tagline = MOTTO.replace(" / ", "\n  ")
    motto = f'<span class=c>{chr(10).join(ART[:6])}</span>\n<span class=g>{chr(10).join(ART[6:])}</span>\n\n  <b>{tagline}</b>\n\n'
    with tempfile.TemporaryDirectory() as tmp:
        size, frames = (1100, 720), []
        for step in range(0, 25):
            body = install(step, pictures)
            whole = (motto + body).split("\n")
            shown = whole if len(whole) < 25 else body.split("\n")
            frames.append((f'<div class="film">{terminal(chr(10).join(shown))}</div>', 2))
        frames[0] = (frames[0][0], 8)
        frames[-1] = (frames[-1][0], 10)
        p = pictures
        for some in (p.report, p.package, p.ports, p.login, p.card, p.block, p.blocked):
            frames.append((f'<div class="film">{some}</div>', 16))
        with open(f"{tmp}/list", "w") as f:
            with ThreadPoolExecutor(4) as pool:
                list(pool.map(lambda i: shot(f"{tmp}/{i}.png", size, frames[i][0]), range(len(frames))))
            for i, (_, wait) in enumerate(frames):
                f.write(f"file '{tmp}/{i}.png'\nduration {wait / 6:.3f}\n")
            f.write(f"file '{tmp}/{len(frames) - 1}.png'\n")
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", f"{tmp}/list", "-vf",
                        "fps=6,split[a][b];[a]palettegen=max_colors=96[p];[b][p]paletteuse=dither=none", name], check=True)


def chats(folder, pictures):
    # Two in a row have the same height, so that the README shows an even table.
    for names, height in ((("login", "address"), 692), (("package", "ports"), 630), (("report", "block"), 510)):
        for name in names:
            shot(f"{folder}/screenshots/{name}.png", (640, height),
                 f'<div class="chat {name}"><header><img src="logo.svg"><span class="brand">ServerQalqon</span></header>'
                 f'{getattr(pictures, "card" if name == "address" else name)}</div>', 1.5)


if __name__ == "__main__":
    shot(f"{HERE}/logo.png", (512, 512), f'<style>body{{background:transparent}}svg{{width:512px;display:block}}</style>{LOGO}')
    for lang, folder in (("en", f"{HERE}/en"), ("uz", f"{HERE}/uz")):
        os.makedirs(f"{folder}/screenshots", exist_ok=True)
        pictures = Pictures(lang)
        banner(f"{folder}/banner.png", (1600, 800), pictures)
        chats(folder, pictures)
        film(f"{folder}/demo.gif", pictures)
