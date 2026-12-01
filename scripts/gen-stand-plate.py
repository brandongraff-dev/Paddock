# Draws the widget's standing plate (132x49, one bit) to sit beside Muybridge's
# gallop plates in internal/dash/web/widget/art.js: same size on the canvas,
# same proportions, hooves on the same ground line. The outline is drawn
# smooth in visual units (a cell is 1.61 times as tall as it is wide), then
# sampled down to cells the way the photographs were.
#
# Run from the repo root (needs Pillow):  python3 scripts/gen-stand-plate.py
# It writes stand.b64 (paste it as the last entry of B64 in art.js) and
# stand_preview.png (the plate beside a gallop plate, at the true aspect).
import re, base64
from PIL import Image, ImageDraw

ART = 'internal/dash/web/widget/art.js'
OUT = '.'  # writes stand.b64 and stand_preview.png here
W, H, ASPECT = 132, 49, 1.61
SS = 10                                  # supersampling
VH = H * ASPECT                          # canvas height in visual units
G = 45.5 * ASPECT                        # the ground line (row 45.5)

big = Image.new('L', (int(W * SS), int(VH * SS)), 0)
d = ImageDraw.Draw(big)


def smooth(pts, rounds=3):
    """Chaikin corner cutting: turns a rough outline into a rounded one."""
    for _ in range(rounds):
        out = []
        for i in range(len(pts)):
            (x0, y0), (x1, y1) = pts[i], pts[(i + 1) % len(pts)]
            out.append((0.75 * x0 + 0.25 * x1, 0.75 * y0 + 0.25 * y1))
            out.append((0.25 * x0 + 0.75 * x1, 0.25 * y0 + 0.75 * y1))
        pts = out
    return pts


def shape(pts, rounds=3, dx=0.0, dy=0.0):
    d.polygon([((x + dx) * SS, (y + dy) * SS) for x, y in smooth(pts, rounds)], fill=255)


# ---- body, neck and head: one outline, clockwise from the poll ----
shape([
    (105.5, 6.8), (110, 8.4), (115.5, 12), (121, 16.6), (125.6, 21), (127.2, 24.6), (125.4, 27.8),   # face to muzzle
    (121.5, 27.6), (117.5, 25.6), (113.5, 25.6), (110.4, 24.4), (108.6, 21.6),                         # jaw, cheek, throat
    (106.2, 24.5), (103.6, 30), (101.4, 36), (100.4, 41),                                              # under the neck to the chest
    (99, 45.5), (93, 47.5), (84, 48.5), (74, 48), (66, 46.5), (60.5, 44.5),                            # belly, tucked up to the flank
    (57, 46), (51, 45), (47.5, 40), (46.5, 34), (47.5, 28.5), (50.5, 25),                              # stifle, buttock, croup
    (56, 23.3), (64, 23.2), (72, 24.3), (79, 24.6), (85, 23.2), (88.5, 21.3),                          # loin, back, withers
    (92.4, 16.2), (96.8, 11), (101.2, 7.6),                                                            # crest of the neck
], rounds=3)
# ears
shape([(102.4, 8.2), (104.2, 2.6), (106.8, 7.6)], rounds=1)


# ---- legs ----
def foreleg(dx):
    shape([(90.2, 43), (98.6, 43), (98, 50), (96.9, 55.5), (97.2, 58), (96.2, 62), (96, 67.5),
           (97, 70), (98.4, G), (92.6, G), (92.9, 70), (92.4, 67.5), (92.2, 62), (91.4, 58),
           (91.6, 55.5), (90.6, 50)], rounds=2, dx=dx)


def hindleg(dx):
    shape([(47.6, 38), (60.8, 41), (61, 47), (59.6, 52.5), (58, 57), (58.4, 60), (57.6, 64), (57.6, 68),
           (58.6, 70.3), (60, G), (54.2, G), (54.5, 70.3), (53.9, 68), (53.6, 63.5), (52.2, 59.5),
           (51.4, 56), (50.6, 50), (48.4, 44)], rounds=2, dx=dx)


foreleg(-8.2)     # far foreleg, a step behind
foreleg(0)
hindleg(9)        # far hind leg, a step ahead
hindleg(0)

# ---- tail: off the top of the croup, hanging, clear of the hocks ----
shape([(50.6, 24.6), (48.6, 25.4), (45.4, 28.5), (43.3, 34), (42.2, 42), (41.9, 51), (42.4, 58.5),
       (43.6, 63.5), (45, 62), (46.2, 56), (46.6, 48), (46.9, 40), (47.6, 33), (49.4, 28.2)], rounds=3)

# ---- sample down to cells ----
small = big.resize((W, H), Image.BOX)
px = small.load()
bits = bytearray((W * H + 7) // 8)
grid = [[1 if px[c, r] >= 118 else 0 for c in range(W)] for r in range(H)]
n = 0
for r in range(H):
    for c in range(W):
        if grid[r][c]:
            bits[(r * W + c) >> 3] |= 1 << (7 - ((r * W + c) & 7)); n += 1
b64 = base64.b64encode(bytes(bits)).decode()
open(OUT + '/stand.b64', 'w').write(b64)

# ---- preview at the true cell aspect, beside a gallop plate ----
s = open(ART).read()
a = s.index('var B64 = ['); b = s.index('];', a)
arr = re.findall(r'"([A-Za-z0-9+/=]+)"', s[a:b])
gb = base64.b64decode(arr[6])
gallop = [[(gb[(r * W + c) >> 3] >> (7 - ((r * W + c) & 7))) & 1 for c in range(W)] for r in range(H)]


def view(p):
    im = Image.new('L', (W, H), 0)
    q = im.load()
    for r in range(H):
        for c in range(W):
            if p[r][c]: q[c, r] = 255
    return im.resize((W * 5, int(H * 5 * ASPECT)), Image.NEAREST)


sheet = Image.new('L', (W * 5 * 2 + 20, int(H * 5 * ASPECT)), 60)
sheet.paste(view(grid), (0, 0)); sheet.paste(view(gallop), (W * 5 + 20, 0))
sheet.save(OUT + '/stand_preview.png')
xs = [c for r in range(H) for c in range(W) if grid[r][c]]
ys = [r for r in range(H) for c in range(W) if grid[r][c]]
print('cells', n, 'cols', min(xs), max(xs), 'rows', min(ys), max(ys))
