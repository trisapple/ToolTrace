import base64

import pytest

from tooltrace import sprites

BLUE, WHITE = (0, 95, 184), (255, 255, 255)


def _box() -> tuple[int, int, bytes]:
    """A 20 x 20 checked box like Sun Valley's: blue fill, a white tick through TICK_AT."""
    px = bytearray()
    for y in range(20):
        for x in range(20):
            on_tick = (5 <= x <= 8 and y == x + 4) or (8 <= x <= 14 and y == 20 - x)
            px += bytes((*(WHITE if on_tick else BLUE), 255))
    return 20, 20, bytes(px)


def test_png_round_trip(tmp_path):
    w, h, px = _box()
    f = tmp_path / "box.png"
    f.write_bytes(base64.b64decode(sprites.png_base64(w, h, px)))
    assert sprites.read_png(f) == (w, h, px)


def test_read_png_rejects_other_files(tmp_path):
    f = tmp_path / "x.png"
    f.write_bytes(b"not a png")
    with pytest.raises(ValueError):
        sprites.read_png(f)


@pytest.mark.parametrize("scale", [1.25, 1.5, 1.75, 2.0])
def test_checked_box_is_smooth(scale):
    w, h, px = sprites.checked_box(_box(), (0, 0, 20, 20), scale)
    assert (w, h) == (round(20 * scale),) * 2

    def at(x, y):
        k = (y * w + x) * 4
        return tuple(px[k:k + 3])
    assert at(4, 4) == BLUE                           # fill away from the tick is untouched
    vx, vy = (round(c * scale) for c in sprites.TICK[1])
    assert at(vx, vy - 1)[0] > 200                    # the tick's corner is drawn in the tick colour
    reds = {px[k] for k in range(0, len(px), 4)}
    assert any(30 < r < 220 for r in reds)            # and its edges are blended, not stepped


def test_only_ticked_sprites_are_redrawn():
    assert sprites.is_checked_box("check-rest") and sprites.is_checked_box("check-focus-hover")
    assert not sprites.is_checked_box("check-unsel-rest")
    assert not sprites.is_checked_box("check-tri-rest")
    assert not sprites.is_checked_box("switch-on-rest")


def test_reads_the_real_sun_valley_sheet():
    sv_ttk = pytest.importorskip("sv_ttk")
    from pathlib import Path
    theme = Path(sv_ttk.__file__).with_name("theme")
    sheet = sprites.read_png(theme / "spritesheet_light.png")
    info = sprites.sprite_info(theme / "sprites_light.tcl")
    assert info["check-rest"][2:] == (20, 20)
    w, h, _ = sprites.checked_box(sheet, info["check-rest"], 1.25)
    assert (w, h) == (25, 25)
