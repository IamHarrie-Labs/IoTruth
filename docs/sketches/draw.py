"""Draws the hand-drawn explainer sketches used in the README.

    pip install pillow
    python docs/sketches/draw.py

Uses a handwriting font when one is installed (Segoe Print, Ink Free or Comic Sans).
"""
import math
import random
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).parent
S = 2  # supersampling
INK = (35, 38, 48)
RED = (201, 52, 44)
GREEN = (34, 125, 72)
BLUE = (38, 92, 180)
PAPER = (253, 251, 244)
YELLOW = (255, 235, 150)
PINK = (255, 214, 210)
MINT = (208, 240, 217)
SKY = (210, 229, 255)

FONTS = ["C:/Windows/Fonts/segoepr.ttf", "C:/Windows/Fonts/Inkfree.ttf", "C:/Windows/Fonts/comic.ttf",
         "/usr/share/fonts/truetype/comic-neue/ComicNeue-Regular.ttf",
         "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]


def font(size):
    for f in FONTS:
        if Path(f).exists():
            return ImageFont.truetype(f, size * S)
    return ImageFont.load_default(size * S)


class Sketch:
    def __init__(self, w, h, seed):
        self.r = random.Random(seed)
        self.img = Image.new("RGB", (w * S, h * S), PAPER)
        self.d = ImageDraw.Draw(self.img)
        self.w, self.h = w, h

    def _wobble(self, a, b, amp=1.6):
        (x1, y1), (x2, y2) = a, b
        n = max(2, int(math.hypot(x2 - x1, y2 - y1) / 18))
        phase = self.r.uniform(0, 6)
        pts = []
        for i in range(n + 1):
            t = i / n
            j = self.r.uniform(-amp, amp) * 0.6 + math.sin(phase + t * 5) * amp * 0.5
            dx, dy = -(y2 - y1), (x2 - x1)
            length = math.hypot(dx, dy) or 1
            pts.append(((x1 + (x2 - x1) * t + dx / length * j) * S, (y1 + (y2 - y1) * t + dy / length * j) * S))
        return pts

    def line(self, a, b, color=INK, width=2.2, passes=2):
        for _ in range(passes):
            self.d.line(self._wobble(a, b), fill=color, width=int(width * S), joint="curve")

    def box(self, x, y, w, h, fill=None, color=INK, width=2.2):
        if fill:
            self.d.polygon([((x + self.r.uniform(-2, 2)) * S, (y + self.r.uniform(-2, 2)) * S),
                            ((x + w + 3) * S, (y + 2) * S), ((x + w - 1) * S, (y + h + 2) * S),
                            ((x + 2) * S, (y + h - 1) * S)], fill=fill)
        for a, b in (((x, y), (x + w, y)), ((x + w, y), (x + w, y + h)),
                     ((x + w, y + h), (x, y + h)), ((x, y + h), (x, y))):
            self.line(a, b, color, width)

    def arrow(self, a, b, color=INK, width=2.4):
        self.line(a, b, color, width)
        ang = math.atan2(b[1] - a[1], b[0] - a[0])
        for off in (2.6, -2.6):
            self.line(b, (b[0] + 15 * math.cos(ang + off), b[1] + 15 * math.sin(ang + off)), color, width)

    def circle(self, cx, cy, rx, ry, color=RED, width=2.4):
        pts = []
        start = self.r.uniform(0, 6)
        for i in range(70):
            t = start + i / 62 * 2 * math.pi
            k = 1 + 0.03 * math.sin(3 * t) + i * 0.0006
            pts.append(((cx + rx * k * math.cos(t)) * S, (cy + ry * k * math.sin(t)) * S))
        self.d.line(pts, fill=color, width=int(width * S), joint="curve")

    def cross(self, x, y, r=11):
        self.line((x - r, y - r), (x + r, y + r), RED, 3.4)
        self.line((x - r, y + r), (x + r, y - r), RED, 3.4)

    def tick(self, x, y, r=11):
        self.line((x - r, y), (x - r / 3, y + r * 0.8), GREEN, 3.4)
        self.line((x - r / 3, y + r * 0.8), (x + r, y - r), GREEN, 3.4)

    def text(self, x, y, s, size=19, color=INK, anchor="la"):
        f = font(size)
        for i, row in enumerate(s.split("\n")):
            self.d.text((x * S, (y + i * size * 1.5) * S), row, font=f, fill=color, anchor=anchor)

    def center(self, x, y, s, size=19, color=INK):
        self.text(x, y, s, size, color, anchor="ma")

    def save(self, name):
        self.img.resize((self.w, self.h), Image.LANCZOS).save(OUT / name, optimize=True)
        print("wrote", name)


def problem():
    k = Sketch(1000, 480, 1)
    k.center(500, 18, "The problem: a label you can't check", 30)
    k.box(50, 100, 300, 280, fill=YELLOW)
    k.center(200, 115, "What the vendor says", 21)
    k.line((75, 158), (325, 158))
    k.text(85, 175, "crypto inside:\n  - AES-256-GCM\n  - SHA-256\n  - ECDSA P-256\n  - ChaCha20", 19)
    k.arrow((370, 235), (590, 235), BLUE)
    k.center(480, 150, "is it true?", 24, BLUE)
    k.center(480, 258, "no source code\nno symbol names", 16, BLUE)
    k.box(620, 100, 330, 280, fill=SKY)
    k.center(785, 115, "What's on the chip", 21)
    k.line((645, 158), (925, 158))
    rows = ["01101001 11010010 0110", "10010110 00101101 1001", "01100011 01111100 0111",
            "11001010 10000010 1100", "00101111 11010100 1010"]
    for i, row in enumerate(rows):
        k.center(785, 178 + i * 34, row, 18)
    k.center(785, 350, "just one big blob", 17, RED)
    k.center(500, 420, "A buyer, auditor or regulator has to take the left box on trust.", 20, RED)
    k.save("1-problem.png")


def how():
    k = Sketch(1000, 520, 2)
    k.center(500, 18, "How IoTruth works", 30)
    k.box(30, 110, 190, 110, fill=SKY)
    k.center(125, 132, "firmware.bin\n(stripped)", 19)
    k.arrow((228, 165), (292, 165))
    k.box(300, 85, 280, 270, fill=YELLOW)
    k.center(440, 98, "look for fingerprints", 20)
    k.line((320, 138), (560, 138))
    k.text(325, 152, "constant tables\nsplit-up constants\ncurve numbers\ncertificates & keys\nTLS cipher lists", 18)
    k.arrow((590, 215), (655, 215))
    k.box(665, 150, 300, 130, fill=MINT)
    k.center(815, 165, "what's really inside", 20)
    k.center(815, 205, "every item with its\nexact byte position", 17)
    k.box(30, 380, 280, 105, fill=PINK)
    k.center(170, 395, "vendor's claims\nSBOM · CBOM · AI-BOM", 18)
    k.arrow((320, 432), (642, 432))
    k.arrow((815, 292), (790, 368))
    k.box(655, 380, 310, 105)
    k.center(810, 392, "verdict", 20)
    k.tick(685, 450)
    k.text(703, 436, "true", 17)
    k.cross(775, 450)
    k.text(793, 436, "false", 17)
    k.text(858, 434, "?", 24, BLUE)
    k.text(878, 438, "can't tell", 14, BLUE)
    k.save("2-how-it-works.png")


def answer_key():
    k = Sketch(1000, 500, 3)
    k.center(500, 18, "How we know we're right: the build is the answer key", 28)
    k.box(40, 190, 170, 90, fill=YELLOW)
    k.center(125, 215, "one build", 22)
    k.arrow((215, 215), (325, 140))
    k.arrow((215, 255), (325, 345))
    k.box(335, 90, 240, 100, fill=SKY)
    k.center(455, 102, "firmware.bin", 21)
    k.center(455, 142, "names removed", 16)
    k.box(335, 300, 240, 100, fill=MINT)
    k.center(455, 312, "linker map", 21)
    k.center(455, 352, "lists what went in", 16)
    k.arrow((585, 140), (690, 140))
    k.box(700, 95, 240, 90)
    k.center(820, 108, "IoTruth's guess\n(sees only the .bin)", 17)
    k.arrow((585, 350), (690, 350))
    k.box(700, 305, 240, 90)
    k.center(820, 318, "the real answer\n(from the map)", 17)
    k.arrow((820, 195), (820, 295), RED)
    k.arrow((820, 295), (820, 195), RED)
    k.text(840, 232, "compare", 21, RED)
    k.center(500, 440, "Nobody labelled anything by hand, so we can't mark our own homework.", 20, RED)
    k.save("3-answer-key.png")


def stacks():
    k = Sketch(1000, 500, 4)
    k.center(500, 18, "One smart plug, five separate crypto libraries", 29)
    k.box(60, 90, 880, 300)
    k.text(80, 100, "ESP32 firmware (Tasmota 16.0.0)", 17)
    names = [("BearSSL", "web & TLS", YELLOW), ("mbedTLS", "chip SDK", SKY), ("wpa_supplicant", "Wi-Fi login", MINT),
             ("Wi-Fi library", "radio traffic", PINK), ("Bluetooth", "pairing", YELLOW)]
    pos = [(95, 160), (380, 160), (665, 160), (235, 275), (525, 275)]
    for (n, what, c), (x, y) in zip(names, pos):
        k.box(x, y, 240, 85, fill=c)
        k.center(x + 120, y + 10, n, 21)
        k.center(x + 120, y + 48, what, 16)
    k.circle(215, 202, 145, 62)
    k.center(500, 410, "Update the one on the vendor's list... and four are left behind.", 21, RED)
    k.center(500, 450, "Across 21 unseen builds: between 3 and 5 libraries in every single one.", 17)
    k.save("4-five-libraries.png")


def blind_spot():
    k = Sketch(1000, 450, 5)
    k.center(500, 18, "The blind spot: careful code leaves no fingerprint", 29)
    k.box(70, 95, 390, 250, fill=MINT)
    k.center(265, 108, "table-based code", 21)
    for i in range(4):
        for j in range(8):
            k.box(110 + j * 39, 165 + i * 28, 32, 22, width=1.3)
    k.center(265, 290, "big recognisable table", 17)
    k.tick(430, 310, 16)
    k.box(540, 95, 390, 250, fill=PINK)
    k.center(735, 108, "constant-time code", 21)
    k.center(735, 170, "x = a * b\nx ^= x >> 7\nx ^= x << 3", 21)
    k.center(735, 290, "just ordinary maths", 17)
    k.cross(895, 312, 15)
    k.center(500, 372, "Safer against attackers, invisible to scanners.\nAll 21 of our misses were this one case (AES-GCM).", 19, RED)
    k.save("5-blind-spot.png")


if __name__ == "__main__":
    problem()
    how()
    answer_key()
    stacks()
    blind_spot()
