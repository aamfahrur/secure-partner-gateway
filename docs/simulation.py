"""Draws docs/simulation.gif, the animation in the README.

Run from the repository root: python docs/simulation.py
Needs Pillow and the Segoe UI and Consolas fonts that come with Windows.
"""
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache

from PIL import Image, ImageColor, ImageDraw, ImageFont

W, H, S = 1200, 740, 2  # shapes are drawn at twice the size for smooth edges
STEP = 70  # milliseconds per frame

BG, WHITE, INK, MUTED, LINE = "#F5F5F3", "#FFFFFF", "#1F2024", "#6C6E76", "#D5D6DA"
TEAL, ORANGE, PURPLE, BLUE, GREEN, YELLOW, RED = (
    "#2FB0A3", "#FF9F55", "#D177EE", "#5B80FF", "#05C96B", "#FFF200", "#F0434F")
FACE, ROOF, SIDE, RIM = "#EEF6FF", "#A9D1FF", "#5B87F5", "#1D2260"
CODE, MINT = "#0C0D10", "#3CCF9A"

A, CLOUD, B = 170, 600, 1030
OUT, BACK = 328, 432  # the lanes from A to B and from B to A
LEFT, RIGHT = 300, 900  # where messages leave and arrive

PROTECT = (("ENCRYPT", ORANGE), ("SIGN", PURPLE), ("TIME", BLUE), ("NONCE", GREEN))
CHECKS = ("Sent just now", "Signature matches", "Never seen before", "Can be decrypted")
FILES = {"regular": "segoeui.ttf", "bold": "segoeuib.ttf", "code": "consola.ttf"}


@lru_cache
def font(size, style="regular"):
    return ImageFont.truetype("C:/Windows/Fonts/" + FILES[style], size)


def ease(t, start, length):
    """0 before start, 1 after start+length, smooth in between."""
    x = min(1, max(0, (t - start) / length))
    return x * x * (3 - 2 * x)


def mix(color, other, amount):
    a, b = ImageColor.getrgb(color), ImageColor.getrgb(other)
    return tuple(round(x + (y - x) * amount) for x, y in zip(a, b))


class Pen:
    """Draws on a transparent tile whose origin is its centre."""

    def __init__(self, w, h):
        self.w, self.h = w, h
        self.im = Image.new("RGBA", (w * S, h * S))
        self.d = ImageDraw.Draw(self.im)

    def at(self, *values):
        return [(v + (self.h if i % 2 else self.w) / 2) * S for i, v in enumerate(values)]

    def box(self, x0, y0, x1, y1, r, fill=None, outline=None, width=0):
        self.d.rounded_rectangle(self.at(x0, y0, x1, y1), r * S, fill, outline, round(width * S))

    def oval(self, x, y, rx, ry, fill):
        self.d.ellipse(self.at(x - rx, y - ry, x + rx, y + ry), fill)

    def line(self, points, fill, width):
        points = [tuple(self.at(*p)) for p in points]
        self.d.line(points, fill, round(width * S), joint="curve")
        r = width * S / 2
        for x, y in (points[0], points[-1]):
            self.d.ellipse([x - r, y - r, x + r, y + r], fill)

    def poly(self, points, fill, rim=None):
        self.d.polygon([tuple(self.at(*p)) for p in points], fill)
        if rim:
            self.line([*points, points[0]], rim, 1.6)

    def text(self, x, y, s, size, fill=INK, style="regular", anchor="mm"):
        self.d.text(tuple(self.at(x, y)), s, fill, font(size * S, style), anchor)

    def lock(self, x, y, color):
        self.d.arc(self.at(x - 8, y - 15, x + 8, y + 3), 180, 360, color, 4 * S)
        for k in (-1, 1):
            self.line([(x + k * 6, y - 6), (x + k * 6, y)], color, 4)
        self.box(x - 12, y - 1, x + 12, y + 15, 4, color)

    def mark(self, x, y, r, good):
        self.oval(x, y, r, r, GREEN if good else RED)
        if good:
            self.line([(x - r * .45, y), (x - r * .1, y + r * .38), (x + r * .5, y - r * .35)], WHITE, r * .24)
        else:
            for k in (-1, 1):
                self.line([(x - r * .36, y - k * r * .36), (x + r * .36, y + k * r * .36)], WHITE, r * .24)

    def done(self):
        return self.im.resize((self.w, self.h), Image.LANCZOS)


# Every element is drawn once per state and then reused.

@lru_cache
def text(s, size, color=INK, style="bold"):
    w = round(font(size, style).getlength(s)) + 16
    p = Pen(w + w % 2, size * 2)
    p.text(0, 0, s, size, color, style)
    return p.done()


@lru_cache
def chip(s, color, on=True, size=25):
    w = round(font(size).getlength(s)) + 34
    p = Pen(w + w % 2 + 4, 56)
    fill, ink = (color, WHITE if color == RED else INK) if on else (mix(color, BG, .78), "#A9AAB0")
    p.box(-w / 2, -24, w / 2, 24, 11, fill)
    p.text(0, -1, s, size, ink)
    return p.done()


@lru_cache
def rack():
    """A server cabinet seen from a corner."""
    p = Pen(170, 250)
    top, h, half, dy = -112, 148, 66, 36
    a, b, c, d = (-half, top + dy), (0, top), (half, top + dy), (0, top + 2 * dy)
    down = lambda q, n=h: (q[0], q[1] + n)
    p.poly([a, d, down(d), down(a)], FACE, RIM)
    p.poly([d, c, down(c), down(d)], SIDE, RIM)
    p.poly([a, b, c, d], ROOF, RIM)
    slope = dy / half
    for block in (22, 98):  # vents
        for i in range(6):
            for j in range(5):
                x = -54 + i * 5.5
                p.oval(x, top + dy + (x + half) * slope + block + j * 6 - 6, 1.6, 1.6, RIM)
    door = lambda x, y: (x, top + 2 * dy - x * slope + y)
    p.poly([door(8, 10), door(58, 10), door(58, h - 10), door(8, h - 10)], "#2B3B9C", RIM)
    for i in range(8):  # drives
        y = 17 + i * 14.5
        p.poly([door(13, y), door(53, y), door(53, y + 8), door(13, y + 8)], ROOF)
        p.poly([door(44, y + 2), door(49, y + 2), door(49, y + 6), door(44, y + 6)], GREEN)
    return p.done()


@lru_cache
def cloud():
    p = Pen(360, 220)
    puffs = [(-105, 6, 58, 40), (-62, -34, 58, 46), (6, -48, 66, 52), (72, -24, 58, 46),
             (108, 14, 54, 38), (-54, 38, 62, 42), (14, 44, 66, 44), (66, 36, 54, 40)]
    for grow, color in ((2, LINE), (0, WHITE)):  # a thin rim around the whole shape
        for x, y, rx, ry in puffs:
            p.oval(x, y, rx + grow, ry + grow, color)
    p.box(-100, -40, 100, 50, 30, WHITE)
    p.text(0, 0, "Internet", 27, INK, "bold")
    return p.done()


@lru_cache
def thief():
    p = Pen(130, 120)
    p.poly([(-50, 52), (-36, 14), (36, 14), (50, 52)], INK)
    p.oval(0, -8, 35, 39, INK)
    p.oval(0, -2, 23, 25, "#F7D9C2")
    p.box(-24, -13, 24, 3, 6, RED)
    for k in (-1, 1):
        p.oval(k * 9.5, -5, 4, 4, WHITE)
    return p.done()


@lru_cache
def packet(s, state="open", color=YELLOW):
    """state: open, locked, changed (locked and altered) or fake."""
    p = Pen(150, 76)
    fill = RED if state in ("changed", "fake") else color
    ink = WHITE if fill == RED else INK
    w = 46 if state == "open" else 62
    p.box(-w - 2, -28, w + 2, 28, 13, BG)  # a rim, to tell a stack apart
    p.box(-w, -26, w, 26, 11, fill)
    if state == "open":
        p.text(0, -1, s, 27, ink)
    else:
        p.lock(-37, 0, ink)
        p.text(18, -1, s, 27, ink)
    if state == "changed":
        p.line([(48, -24), (55, -8), (46, 4), (54, 24)], WHITE, 3)
    return p.done()


@lru_cache
def screen(title, lines, color):
    p = Pen(380, 150)
    p.text(0, -58, title, 20, MUTED, "bold")
    p.box(-180, -38, 180, 66, 12, CODE)
    for i, s in enumerate(lines):
        p.text(-160, -14 + i * 28, s, 20, color, "code", "lm")
    return p.done()


@lru_cache
def checklist(results):
    p = Pen(290, 150)
    for i, s in enumerate(CHECKS):
        y = -51 + i * 34
        result = results[i] if i < len(results) else None
        if result is None:
            p.oval(-122, y, 12, 12, LINE)
            p.oval(-122, y, 9.5, 9.5, BG)
        else:
            p.mark(-122, y, 12, result == "y")
        p.text(-98, y - 1, s, 21, "#A9AAB0" if result is None else RED if result == "n" else INK, anchor="lm")
    return p.done()


@lru_cache
def badge(good):
    p = Pen(70, 70)
    p.oval(0, 0, 30, 30, BG)
    p.mark(0, 0, 26, good)
    return p.done()


@lru_cache
def background():
    im = Image.new("RGB", (W, H), BG)
    tag = Pen(320, 60)
    tag.box(-148, -22, 148, 22, 9, TEAL)
    tag.text(0, -2, "github.com/aamfahrur", 24, WHITE, "bold")
    put(im, tag.done(), 176, 48)
    title = text("Secure Server-to-Server Communication", 28)
    put(im, title, W - 20 - title.width / 2, 48)
    put(im, text("Message Protection", 24), A, 112)
    put(im, text("Receiver Checks", 24), B, 112)
    p = Pen(W, H)
    for y, way in ((OUT, 1), (BACK, -1)):
        for x0, x1 in ((252, 424), (776, 948)):
            x0, x1 = (x0, x1)[::way]
            p.line([(x0 - W / 2, y - H / 2), (x1 - W / 2, y - H / 2)], INK, 2)
            p.line([(x1 - W / 2 - way * 9, y - H / 2 - 6), (x1 - W / 2, y - H / 2), (x1 - W / 2 - way * 9, y - H / 2 + 6)], INK, 2)
    put(im, p.done(), W / 2, H / 2)
    put(im, cloud(), CLOUD, 380)
    for x, name in ((A, "Server A"), (B, "Server B")):
        put(im, rack(), x, 390)
        put(im, text(name, 26), x, 532)
    return im


def put(im, sprite, x, y, alpha=1.0):
    if alpha <= 0:
        return
    mask = sprite.getchannel("A")
    if alpha < 1:
        mask = mask.point(lambda a: round(a * alpha))
    im.paste(sprite.convert("RGB"), (round(x - sprite.width / 2), round(y - sprite.height / 2)), mask)


CIPHER = ("dbf834d736239739e0682c62", "6c1a4b83135122523df7147d", "2befe96fbeb3275df848aec4")
PLAIN = ('{', '  "message": "hello, B"', '}')


def stage(topic, color, caption, chips="", results="", seen=None, attacker=False):
    """chips lists the first letters of the protections to highlight."""
    im = background().copy()
    for i, (s, c) in enumerate(PROTECT):
        put(im, chip(s, c, s[0] in chips), A + (-66, 72)[i % 2], 160 + i // 2 * 58)
    put(im, checklist(results), B + 10, 200)
    if attacker:
        put(im, thief(), CLOUD, 172)
        put(im, text("Attacker", 21), CLOUD, 246)
    if seen:
        put(im, seen, CLOUD, 554)
    if topic:
        put(im, chip(topic, color, size=22), CLOUD, 656)
    put(im, text(caption, 30), CLOUD, 702)
    return im


def on_wire(title="What the internet sees"):
    return screen(title, CIPHER, MINT)


def ticks(t, start, results):
    """Reveals one check result at a time."""
    return results[:max(0, int((t - start) / 0.45) + 1)] if t >= start else ""


def travel(t, start, length, a, b):
    return a + (b - a) * ease(t, start, length)


def protect(t):
    n = max(0, min(4, int((t - 1.2) / 0.7) + 1)) if t >= 1.2 else 0
    im = stage("1. Protect", YELLOW, "Server A wants to send Server B a message" if n == 0 else "It encrypts, signs, dates and numbers the message",
               "ESTN"[:n], seen=screen("The message", PLAIN, WHITE) if n == 0 else screen("The protected message", CIPHER, MINT))
    put(im, packet("REQ", "locked" if n else "open"), LEFT + 40, OUT, ease(t, 0.3, 0.3))
    return im


def send(t):
    results = ticks(t, 3.3, "yyyy")
    im = stage("2. Send", YELLOW, "On the way, nobody can read it" if t < 3.1 else "Server B checks everything before it trusts the message",
               "E" if t < 3.1 else "ESTN", results, on_wire())
    x = travel(t, 0.2, 1.0, LEFT + 40, CLOUD) if t < 1.9 else travel(t, 1.9, 1.0, CLOUD, RIGHT - 40)
    put(im, packet("REQ", "locked"), x, OUT, 1 - ease(t, 5.0, 0.3))
    if t > 5.1:
        put(im, badge(True), B + 66, 300)
    return im


def reply(t):
    im = stage("3. Reply", TEAL, "The reply is protected in the same way", "ESTN", seen=on_wire())
    put(im, packet("RES", "locked", TEAL), travel(t, 0.5, 1.9, RIGHT - 40, LEFT + 40), BACK, ease(t, 0.1, 0.3) - ease(t, 2.7, 0.3))
    if t > 2.8:
        put(im, badge(True), A + 66, 300)
    return im


def rejected(im, t, start):
    if t > start:
        put(im, badge(False), B + 66, 300)


def tamper(t):
    im = stage("Attack: change it", RED, "An attacker changes the message on the way" if t < 3.2 else "The signature no longer matches, so it is rejected",
               "" if t < 3.2 else "S", ticks(t, 3.3, "yn"), on_wire(), True)
    x = travel(t, 0.3, 0.9, LEFT + 40, CLOUD) if t < 2.2 else travel(t, 2.2, 0.9, CLOUD, RIGHT - 40)
    put(im, packet("REQ", "changed" if t > 1.6 else "locked"), x, OUT, 1 - ease(t, 4.9, 0.4))
    rejected(im, t, 4.0)
    return im


def replay(t):
    im = stage("Attack: send it again", RED, "An attacker records a real message and resends it" if t < 3.0 else "Its number was already used, so it is rejected",
               "" if t < 3.0 else "N", ticks(t, 3.1, "yyn"), on_wire(), True)
    for i in (2, 1, 0):
        gap = ease(t, 0.3, 0.6) * i
        x = travel(t, 1.7 + i * 0.25, 0.9, CLOUD, RIGHT - 58) - 12 + gap * 12
        put(im, packet("REQ", "locked"), x, OUT + 6 - gap * 8, 1 - ease(t, 5.1, 0.4))
    rejected(im, t, 4.2)
    return im


def forge(t):
    im = stage("Attack: pretend to be Server A", RED, "An attacker writes a message in Server A's name" if t < 2.6 else "Only Server A can make its signature, so it is rejected",
               "" if t < 2.6 else "S", ticks(t, 2.7, "yn"), None, True)
    put(im, packet("REQ", "fake"), travel(t, 1.5, 0.9, CLOUD, RIGHT - 40), OUT, ease(t, 0.3, 0.3) - ease(t, 4.6, 0.4))
    rejected(im, t, 3.4)
    return im


def ending(t):
    im = stage("", None, "", "ESTN", "yyyy")
    put(im, badge(True), A + 66, 300)
    put(im, badge(True), B + 66, 300)
    for i, (s, c) in enumerate((("Private", ORANGE), ("Unchanged", PURPLE), ("Authentic", BLUE), ("Accepted once", GREEN))):
        put(im, chip(s, c, size=27), (322, 487, 666, 870)[i], 620, ease(t, 0.2 + i * 0.4, 0.3))
    put(im, text("Safe, even when the network is not", 32), CLOUD, 690, ease(t, 1.9, 0.3))
    return im


SCENES = [(protect, 5.4), (send, 6.4), (reply, 4.2), (tamper, 6.0), (replay, 6.4), (forge, 5.8), (ending, 5.0)]


def frame(job):
    i, t = job
    return SCENES[i][0](t)


def main():
    jobs = [(i, k * STEP / 1000) for i, (_, s) in enumerate(SCENES) for k in range(round(s * 1000 / STEP))]
    with ProcessPoolExecutor(6) as pool:
        frames = list(pool.map(frame, jobs, chunksize=16))
    # One palette for all frames, without dithering, keeps still areas still.
    samples = frames[::len(frames) // 24]
    sheet = Image.new("RGB", (W, H * len(samples)))
    for i, f in enumerate(samples):
        sheet.paste(f, (0, i * H))
    exact = (BG, WHITE, INK, MUTED, LINE, TEAL, ORANGE, PURPLE, BLUE, GREEN, YELLOW, RED, FACE, ROOF, SIDE, RIM, CODE, MINT)
    colors = sheet.quantize(256 - len(exact), Image.Quantize.MEDIANCUT).getpalette()[:3 * (256 - len(exact))]
    for color in exact:
        colors += ImageColor.getrgb(color)
    palette = Image.new("P", (1, 1))
    palette.putpalette(colors)
    frames = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
    frames[0].save("docs/simulation.gif", save_all=True, append_images=frames[1:], duration=STEP, loop=0, optimize=False)


if __name__ == "__main__":
    main()
