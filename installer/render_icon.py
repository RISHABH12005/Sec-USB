"""Render the original Sec-USB mark for Tk, desktop menus and Windows."""

from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parents[1] / "secusb"
INK = "#102035"
MINT = "#5EE1CF"
WHITE = "#F3FAFF"


def mark(size):
    scale = 8
    image = Image.new("RGBA", (size * scale,) * 2)
    draw = ImageDraw.Draw(image)

    def box(coords, radius, color):
        points = [round(v * size * scale / 32) for v in coords]
        draw.rounded_rectangle(points, round(radius * size * scale / 32), fill=color)

    box((0, 0, 32, 32), 7, INK)
    box((10, 3, 22, 13), 1, WHITE)
    box((12, 5, 15, 8), 0, INK)
    box((17, 5, 20, 8), 0, INK)
    box((6, 10, 26, 29), 4, MINT)
    box((11, 13, 21, 23), 5, INK)
    box((13.5, 15.5, 18.5, 22), 2.5, MINT)
    box((9, 18, 23, 26), 1.5, INK)
    if size >= 24:
        box((15, 20, 17, 24), 1, WHITE)
    return image.resize((size, size), Image.Resampling.LANCZOS)


if __name__ == "__main__":
    icons = [mark(n) for n in (16, 20, 24, 32, 40, 48, 64, 128, 256)]
    icons[-1].save(OUT / "sec-usb.png")
    icons[-1].save(
        OUT / "sec-usb.ico", sizes=[i.size for i in icons], append_images=icons[:-1]
    )
    with Image.open(OUT / "sec-usb.ico") as ico:
        assert ico.ico.sizes() == {i.size for i in icons}
