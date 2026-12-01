"""Generates icon.ico (run once before building)."""
from PIL import Image, ImageDraw, ImageFont

S = 256
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)
d.rounded_rectangle((8, 8, S - 8, S - 8), radius=56, fill=(124, 92, 255))
d.rounded_rectangle((52, 40, S - 52, 128), radius=16, fill=(30, 31, 38))
d.rounded_rectangle((52, 136, S - 52, 216), radius=16, fill=(30, 31, 38))
try:
    font = ImageFont.truetype("segoeuib.ttf", 54)
except OSError:
    font = ImageFont.load_default()
d.text((S / 2, 84), "3DS", font=font, fill="white", anchor="mm")
# unlocked padlock on the lower screen
d.rounded_rectangle((104, 166, 152, 204), radius=6, fill="white")
d.arc((108, 136, 148, 180), 180, 330, fill="white", width=8)
img.save("icon.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
