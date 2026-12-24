#!/usr/bin/env python3
"""Draw site/og.png, the 1200x630 social preview. Needs pycairo; run it by hand."""

import math
import os

import cairo

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WIDTH, HEIGHT = 1200, 630
NAME = "ProxyWall"
LINES = ("System-wide proxy", "client for Linux", "with a kill switch")


def colour(value):
    return tuple(int(value[i:i + 2], 16) / 255 for i in (1, 3, 5))


def rounded(context, x, y, width, height, radius):
    context.new_sub_path()
    context.arc(x + width - radius, y + radius, radius, -math.pi / 2, 0)
    context.arc(x + width - radius, y + height - radius, radius, 0, math.pi / 2)
    context.arc(x + radius, y + height - radius, radius, math.pi / 2, math.pi)
    context.arc(x + radius, y + radius, radius, math.pi, 3 * math.pi / 2)
    context.close_path()


def icon(context, x, y, size):
    """The same shapes as data/icons/proxywall.svg."""
    context.save()
    context.translate(x, y)
    context.scale(size / 128, size / 128)
    gradient = cairo.LinearGradient(0, 6, 0, 122)
    gradient.add_color_stop_rgb(0, *colour("#1b2744"))
    gradient.add_color_stop_rgb(1, *colour("#0c1322"))
    rounded(context, 6, 6, 116, 116, 28)
    context.set_source(gradient)
    context.fill()
    context.set_source_rgb(*colour("#2fd47f"))
    context.set_line_cap(cairo.LINE_CAP_ROUND)
    context.set_line_width(7)
    context.arc(64, 64, 40, 0, 2 * math.pi)
    context.stroke()
    context.set_line_width(8)
    # The open ring: the long way round a circle of radius 19, leaving the top free.
    centre_y = 50.5 + math.sqrt(19 ** 2 - 12.5 ** 2)
    left = math.atan2(50.5 - centre_y, -12.5)
    right = math.atan2(50.5 - centre_y, 12.5)
    context.new_sub_path()
    context.arc(64, centre_y, 19, right, left)
    context.stroke()
    context.move_to(64, 41)
    context.line_to(64, 62)
    context.stroke()
    context.restore()


def text(context, value, x, y, size, rgb, bold=False):
    weight = cairo.FONT_WEIGHT_BOLD if bold else cairo.FONT_WEIGHT_NORMAL
    context.select_font_face("Ubuntu", cairo.FONT_SLANT_NORMAL, weight)
    context.set_font_size(size)
    context.set_source_rgb(*rgb)
    context.move_to(x, y)
    context.show_text(value)


def main():
    surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, WIDTH, HEIGHT)
    context = cairo.Context(surface)
    context.set_source_rgb(*colour("#0e1526"))
    context.paint()

    icon(context, 58, 100, 120)
    text(context, NAME, 64, 306, 68, colour("#ffffff"), bold=True)
    for number, line in enumerate(LINES):
        text(context, line, 66, 378 + number * 50, 39, colour("#c9d3e6"))

    shot = cairo.ImageSurface.create_from_png(os.path.join(ROOT, "docs", "images", "connected.png"))
    width = 660
    scale = width / shot.get_width()
    height = shot.get_height() * scale
    x, y = WIDTH - width - 48, (HEIGHT - height) / 2
    context.save()
    rounded(context, x, y, width, height, 16)
    context.clip()
    context.translate(x, y)
    context.scale(scale, scale)
    context.set_source_surface(shot, 0, 0)
    context.get_source().set_filter(cairo.FILTER_BEST)
    context.paint()
    context.restore()
    rounded(context, x, y, width, height, 16)
    context.set_source_rgba(1, 1, 1, 0.16)
    context.set_line_width(2)
    context.stroke()

    surface.write_to_png(os.path.join(ROOT, "site", "og.png"))


if __name__ == "__main__":
    main()
