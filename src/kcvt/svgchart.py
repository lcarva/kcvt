"""Tiny SVG chart builders (zero-dependency dashboard rendering).

Hand-rolled primitives good enough for the dashboard's line/band/bar/histogram
charts: consistent framing, nice-ish ticks, legends, hover titles on points,
printed labels on notable points, and dashed styling for provisional data.
No interactivity beyond native SVG ``<title>`` hovers - the dashboard's
severity filter toggles pre-rendered variants with a few lines of JS.

Charts can also use a calendar x axis: pass ``x_is_date=True`` and feed x
values as ``date.toordinal()`` day numbers.  Ticks then land on month
boundaries (stepping up to quarters/half-years/years as the span grows) with
``Apr 2025``-style labels, and default hover titles show ISO dates.
"""

from __future__ import annotations

import html
import math
from datetime import date
from typing import Optional

PALETTE = [
    "#2563eb",  # blue
    "#dc2626",  # red
    "#059669",  # green
    "#d97706",  # amber
    "#7c3aed",  # violet
    "#0891b2",  # cyan
    "#be185d",  # pink
    "#4b5563",  # gray
]

BAND_FILL = {
    "0.1-0.9": "#dbeafe",
    "0.25-0.75": "#bfdbfe",
}


def _nice_ticks(lo: float, hi: float, n: int = 5) -> list[float]:
    if hi <= lo:
        return [lo]
    raw = (hi - lo) / n
    mag = 10 ** math.floor(math.log10(raw)) if raw > 0 else 1
    for m in (1, 2, 2.5, 5, 10):
        step = m * mag
        if step >= raw:
            break
    ticks = []
    t = math.floor(lo / step) * step
    while t <= hi + step * 0.01:
        if t >= lo - step * 0.01:
            ticks.append(round(t, 10))
        t += step
    return ticks


def _fmt_num(v: float) -> str:
    if v == int(v):
        return f"{int(v):,}"
    return f"{v:,.1f}"


_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _date_ticks(lo: float, hi: float, max_ticks: int = 12) -> list[tuple[float, str]]:
    """Month-aligned ``(ordinal, label)`` ticks across a day-ordinal span.

    ``lo``/``hi`` are ``date.toordinal()`` values.  The step grows through
    1, 2, 3, 6, 12, 24 months until at most ``max_ticks`` ticks fit; steps of
    a year or more label the bare year.  Ticks land on the first of the month,
    aligned to the step grid (3 -> Jan/Apr/Jul/Oct, 6 -> Jan/Jul, 12 -> Jan).
    A span holding no month boundary falls back to one ISO-date label at
    ``lo``, so the axis is never silently empty.
    """
    if hi <= lo:
        return []
    d0, d1 = date.fromordinal(int(lo)), date.fromordinal(int(hi))
    n_months = (d1.year - d0.year) * 12 + d1.month - d0.month
    for step in (1, 2, 3, 6, 12, 24):
        if n_months <= step * max_ticks:
            break
    out: list[tuple[float, str]] = []
    mi = d0.year * 12 + (d0.month - 1)
    mi -= mi % step
    while True:
        y, m = divmod(mi, 12)
        first = date(y, m + 1, 1)
        if first > d1:
            break
        if first >= d0:
            label = f"{_MONTHS[m]} {y}" if step < 12 else str(y)
            out.append((float(first.toordinal()), label))
        mi += step
    if not out:
        out.append((lo, d0.isoformat()))
    return out


class Chart:
    """An SVG canvas with axes; add lines, bands, and bars."""

    def __init__(
        self,
        width: int = 880,
        height: int = 320,
        margin: tuple[int, int, int, int] = (56, 16, 40, 56),
        x_label: str = "",
        y_label: str = "",
        x_is_date: bool = False,
    ):
        self.w, self.h = width, height
        self.m_top, self.m_right, self.m_bottom, self.m_left = margin
        self.x_label, self.y_label = x_label, y_label
        # date mode: x values are day ordinals (date.toordinal()); ticks
        # become month-boundary labels and default hover titles show ISO dates
        self.x_is_date = x_is_date
        self.parts: list[str] = []
        self.legend: list[tuple[str, str, str]] = []  # (label, color, style)
        self._x_domain: Optional[tuple[float, float]] = None
        self._y_domain: Optional[tuple[float, float]] = None
        self.x_tick_labels: dict[float, str] = {}  # tick value -> custom label

    # ---------------------------------------------------------- coordinates

    def set_domains(self, xs: list[float], ys: list[float], y_zero: bool = False):
        xlo, xhi = (min(xs), max(xs)) if xs else (0, 1)
        ylo, yhi = (min(ys), max(ys)) if ys else (0, 1)
        if xlo == xhi:
            xlo, xhi = xlo - 1, xhi + 1
        if ylo == yhi:
            ylo, yhi = 0, yhi + 1
        if y_zero:
            ylo = min(0, ylo)
        self._x_domain = (xlo, xhi)
        self._y_domain = (ylo, yhi)
        return self

    def _sx(self, x: float) -> float:
        xlo, xhi = self._x_domain or (0, 1)
        pad = 6
        w = self.w - self.m_left - self.m_right - 2 * pad
        return self.m_left + pad + (x - xlo) / (xhi - xlo) * w

    def _sy(self, y: float) -> float:
        ylo, yhi = self._y_domain or (0, 1)
        pad = 6
        h = self.h - self.m_top - self.m_bottom - 2 * pad
        return self.h - self.m_bottom - pad - (y - ylo) / (yhi - ylo) * h

    def _fmt_x(self, x: float) -> str:
        """Human text for an x value: ISO date in date mode, else a number."""
        if self.x_is_date:
            return date.fromordinal(int(round(x))).isoformat()
        return _fmt_num(x)

    # ------------------------------------------------------------- elements

    def line(
        self,
        points: list[tuple[float, float]],
        color: str,
        label: str = "",
        dash: bool = False,
        width: float = 1.8,
        titles: bool = False,
        title_texts: Optional[list[str]] = None,
    ):
        """Draw a polyline; ``titles``/``title_texts`` add hoverable points.

        ``title_texts`` (one string per point, parallel to ``points``)
        overrides the default ``x: y`` hover text - used for calendar dates,
        release names and per-release deltas on the lifecycle charts.  Hover
        points render for lines up to 400 points long, comfortably above the
        ~140 releases a busy series ships in the CNA era.
        """
        if len(points) < 1:
            return self
        pts = " ".join(f"{self._sx(x):.1f},{self._sy(y):.1f}" for x, y in points)
        d = ' stroke-dasharray="5,3"' if dash else ""
        self.parts.append(
            f'<polyline points="{pts}" fill="none" stroke="{color}" '
            f'stroke-width="{width}"{d} stroke-linejoin="round"/>'
        )
        if (titles or title_texts is not None) and len(points) <= 400:
            for i, (x, y) in enumerate(points):
                if title_texts is not None and i < len(title_texts):
                    txt = title_texts[i]
                else:
                    txt = f"{self._fmt_x(x)}: {_fmt_num(y)}"
                self.parts.append(
                    f'<circle cx="{self._sx(x):.1f}" cy="{self._sy(y):.1f}" r="2.4" '
                    f'fill="{color}"><title>{html.escape(txt)}</title></circle>'
                )
        if label:
            self.legend.append((label, color, "dash" if dash else "solid"))
        return self

    def band(
        self,
        xs: list[float],
        y0: list[float],
        y1: list[float],
        fill: str,
        label: str = "",
        opacity: float = 0.35,
    ):
        if not xs:
            return self
        up = " ".join(f"{self._sx(x):.1f},{self._sy(y):.1f}" for x, y in zip(xs, y0))
        down = " ".join(f"{self._sx(x):.1f},{self._sy(y):.1f}" for x, y in zip(xs, reversed(y1)))
        self.parts.append(
            f'<polygon points="{up} {down}" fill="{fill}" fill-opacity="{opacity}" '
            f'stroke="none"/>'
        )
        if label:
            self.legend.append((label, fill, "band"))
        return self

    def bars(
        self,
        xs: list[float],
        ys: list[float],
        color: str,
        label: str = "",
        provisional: Optional[list[bool]] = None,
        width_frac: float = 0.7,
    ):
        if not xs:
            return self
        xlo, xhi = self._x_domain or (0, 1)
        span = (xhi - xlo) or 1
        n = max(len(xs), 2)
        bw = span / n * width_frac
        for i, (x, y) in enumerate(zip(xs, ys)):
            prov = provisional[i] if provisional else False
            c = color if not prov else "#9ca3af"
            op = 1.0 if not prov else 0.45
            x0 = self._sx(x) - bw / 2 * (self.w - self.m_left - self.m_right) / span
            y0, y1 = self._sy(y), self._sy(0 if (self._y_domain or (0, 1))[0] <= 0 else (self._y_domain or (0,1))[0])
            hgt = max(0.5, y0 - y1)
            tip = f" (provisional)" if prov else ""
            self.parts.append(
                f'<rect x="{x0:.1f}" y="{y0:.1f}" width="{bw * (self.w - self.m_left - self.m_right) / span:.1f}" '
                f'height="{hgt:.1f}" fill="{c}" fill-opacity="{op}">'
                f"<title>{html.escape(f'{self._fmt_x(x)}: {_fmt_num(y)}{tip}')}</title></rect>"
            )
        if label:
            self.legend.append((label, color, "bar"))
        return self

    def hline(self, y: float, color: str = "#9ca3af", dash: bool = True, label: str = ""):
        ypix = self._sy(y)
        d = ' stroke-dasharray="4,4"' if dash else ""
        self.parts.append(
            f'<line x1="{self.m_left}" x2="{self.w - self.m_right}" '
            f'y1="{ypix:.1f}" y2="{ypix:.1f}" stroke="{color}" stroke-width="1"{d}/>'
        )
        if label:
            self.legend.append((label, color, "dash"))
        return self

    def vspan(self, x: float, color: str = "#f3f4f6", to: Optional[float] = None):
        """Shade everything right of x (provisional zone), inside the frame."""
        xpix = self._sx(x)
        x0 = max(xpix, self.m_left)
        width = self.w - self.m_right - x0
        if width <= 0:
            return self
        self.parts.append(
            f'<rect x="{x0:.1f}" y="{self.m_top}" '
            f'width="{width:.1f}" '
            f'height="{self.h - self.m_top - self.m_bottom:.1f}" fill="{color}"/>'
        )
        return self

    def label_point(
        self, x: float, y: float, text: str, color: str = "#111827", above: bool = True
    ):
        """A ringed point with a printed label - the release annotations.

        ``line()`` hovers every point; this marks the few the eye should
        catch without hovering (the biggest jumps, the latest release).  The
        text anchor clamps at the plot edges so edge labels stay inside the
        frame, and the baseline is kept clear of the margins.
        """
        xp, yp = self._sx(x), self._sy(y)
        ty = yp + (-9 if above else 15)
        ty = min(max(ty, self.m_top + 8), self.h - self.m_bottom - 2)
        half = 3.0 * len(text)
        if xp + half > self.w - self.m_right - 4:
            anchor = "end"
        elif xp - half < self.m_left + 4:
            anchor = "start"
        else:
            anchor = "middle"
        self.parts.append(
            f'<circle cx="{xp:.1f}" cy="{yp:.1f}" r="4.2" fill="none" '
            f'stroke="{color}" stroke-width="1.6"/>'
            f'<text x="{xp:.1f}" y="{ty:.1f}" text-anchor="{anchor}" '
            f'font-size="10" font-weight="600" fill="{color}">'
            f"{html.escape(text)}</text>"
        )
        return self

    # -------------------------------------------------------------- render

    def _x_ticks(self) -> list[tuple[float, Optional[str]]]:
        """(tick, forced_label) pairs; label None means "format numerically"."""
        xlo, xhi = self._x_domain or (0, 1)
        if self.x_is_date:
            return _date_ticks(xlo, xhi)
        return [(t, None) for t in _nice_ticks(xlo, xhi, 6)]

    def render(self, title: str = "") -> str:
        # frame + gridlines + ticks
        grid = []
        ylo, yhi = self._y_domain or (0, 1)
        for t in _nice_ticks(ylo, yhi, 5):
            y = self._sy(t)
            grid.append(
                f'<line x1="{self.m_left}" x2="{self.w - self.m_right}" y1="{y:.1f}" '
                f'y2="{y:.1f}" stroke="#e5e7eb" stroke-width="1"/>'
                f'<text x="{self.m_left - 8}" y="{y + 4:.1f}" text-anchor="end" '
                f'font-size="11" fill="#6b7280">{_fmt_num(t)}</text>'
            )
        for t, forced in self._x_ticks():
            x = self._sx(t)
            label = self.x_tick_labels.get(round(t, 6))
            if label is None:
                label = forced if forced is not None else _fmt_num(t)
            grid.append(
                f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{self.m_top}" '
                f'y2="{self.h - self.m_bottom}" stroke="#f3f4f6" stroke-width="1"/>'
                f'<text x="{x:.1f}" y="{self.h - self.m_bottom + 16}" text-anchor="middle" '
                f'font-size="11" fill="#6b7280">{html.escape(label)}</text>'
            )
        if self.x_label:
            grid.append(
                f'<text x="{(self.m_left + self.w - self.m_right) / 2}" y="{self.h - 6}" '
                f'text-anchor="middle" font-size="11" fill="#9ca3af">{html.escape(self.x_label)}</text>'
            )
        if self.y_label:
            grid.append(
                f'<text x="14" y="{(self.m_top + self.h - self.m_bottom) / 2}" '
                f'text-anchor="middle" font-size="11" fill="#9ca3af" '
                f'transform="rotate(-90 14 {(self.m_top + self.h - self.m_bottom) / 2})">'
                f"{html.escape(self.y_label)}</text>"
            )

        legend_svg = []
        lx = self.m_left + 4
        ly = self.m_top - 10 if self.m_top >= 30 else 12
        for label, color, style in self.legend:
            if style == "band":
                legend_svg.append(
                    f'<rect x="{lx}" y="{ly - 7}" width="14" height="9" fill="{color}" '
                    f'fill-opacity="0.5"/>'
                )
            elif style == "bar":
                legend_svg.append(f'<rect x="{lx}" y="{ly - 7}" width="12" height="9" fill="{color}"/>')
            elif style == "dash":
                legend_svg.append(
                    f'<line x1="{lx}" x2="{lx + 14}" y1="{ly - 3}" y2="{ly - 3}" '
                    f'stroke="{color}" stroke-width="2" stroke-dasharray="4,3"/>'
                )
            else:
                legend_svg.append(
                    f'<line x1="{lx}" x2="{lx + 14}" y1="{ly - 3}" y2="{ly - 3}" '
                    f'stroke="{color}" stroke-width="2"/>'
                )
            legend_svg.append(
                f'<text x="{lx + 18}" y="{ly}" font-size="11" fill="#374151">'
                f"{html.escape(label)}</text>"
            )
            lx += 18 + 7.2 * len(label) + 14

        title_svg = ""
        if title:
            # The legend row shares the y = m_top - 10 baseline; when both are
            # drawn, the title would paint over the first legend labels. Put
            # the title on its own line above the legend instead.
            ty = self.m_top - 10
            if self.legend:
                ty = max(14, ly - 18)
            title_svg = (
                f'<text x="{self.m_left}" y="{ty}" font-size="13" '
                f'font-weight="600" fill="#111827">{html.escape(title)}</text>'
            )

        # re-insert gridlines beneath parts
        body = "\n".join(grid + self.parts + legend_svg + [title_svg])
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {self.w} {self.h}" '
            f'width="100%" style="max-width:{self.w}px;background:#fff">'
            f"{body}</svg>"
        )


class Raw(str):
    """Pre-rendered HTML for a table cell: emitted verbatim, never escaped.

    ``table()`` escapes all cell content by default; wrap a cell in ``Raw``
    to opt out when the caller has already composed safe markup (dynamic
    parts escaped by hand, tags authored by the renderer).
    """


def table(
    headers: list[str],
    rows: list[list],
    cls: str = "",
) -> str:
    """Simple HTML table; cells are HTML-escaped unless wrapped in ``Raw``."""
    head = "".join(f"<th>{html.escape(str(h))}</th>" for h in headers)
    body = []
    for r in rows:
        tds = []
        for cell in r:
            if isinstance(cell, Raw):  # trusted pre-rendered HTML
                tds.append(f"<td>{cell}</td>")
            elif isinstance(cell, tuple):  # (text, class)
                tds.append(f'<td class="{cell[1]}">{html.escape(str(cell[0]))}</td>')
            else:
                tds.append(f"<td>{html.escape(str(cell))}</td>")
        body.append("<tr>" + "".join(tds) + "</tr>")
    return (
        f'<table class="{cls}"><thead><tr>{head}</tr></thead>'
        f"<tbody>{''.join(body)}</tbody></table>"
    )
