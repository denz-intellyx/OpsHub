"""The report files: the full list for Excel, and a summary in PDF.

The libraries load only when a report is made, so the web app stays small.
"""
import io
from datetime import datetime
from pathlib import Path

from . import items

FONTS = Path(__file__).with_name("fonts")
MAX_EMAILS = 20_000  # keeps the web app inside its memory limit
PDF_EMAILS = 300
COLORS = {"missed": "#B3261E", "late": "#8A5300", "wait": "#1F4591", "ontime": "#1B6B43"}
INK, MUTED, LINE, NAVY = (6, 30, 71), (89, 95, 97), (201, 216, 243), (6, 30, 71)


def hours(seconds):
    return int(seconds / 360) / 10  # rounded down to one decimal


def client(i):
    return i["client_name"] or i["client"]


def excel(cfg, found, states, name, folder=None):
    """found: every email in the dates. states: the ones to list. The totals always count all of them."""
    import xlsxwriter

    out, tz = io.BytesIO(), cfg.clock.tz
    book = xlsxwriter.Workbook(out, {"constant_memory": True, "tmpdir": folder})
    font = {"font_name": "Calibri", "font_size": 11, "valign": "top"}
    head = book.add_format({**font, "bold": True, "font_color": "white", "bg_color": "#1F4591", "valign": "vcenter"})
    text, number = book.add_format(font), book.add_format({**font, "num_format": "0.0"})
    when = book.add_format({**font, "num_format": "mmm d, yyyy h:mm AM/PM", "align": "left"})
    score = book.add_format({**font, "num_format": "0%"})
    color = {s: book.add_format({**font, "bold": True, "font_color": c}) for s, c in COLORS.items()}

    def sheet(title, columns):
        ws = book.add_worksheet(title)
        for n, (label, width) in enumerate(columns):
            ws.set_column(n, n, width)
        ws.set_row(0, 22)
        for n, (label, width) in enumerate(columns):
            ws.write_string(0, n, label, head)
        ws.freeze_panes(1, 0)
        ws.set_landscape()
        ws.fit_to_pages(1, 0)
        ws.repeat_rows(0)
        return ws

    def date(ws, row, col, ts):
        if ts:
            ws.write_datetime(row, col, datetime.fromtimestamp(ts, tz).replace(tzinfo=None, microsecond=0), when)

    columns = [("No.", 6), ("Status", 18), ("Staff", 26), ("Client", 28), ("Subject", 52), ("Received", 22),
               ("Office hours", 13), ("Reply due", 22), ("Replied", 22), ("Company", 14), ("Type", 11),
               ("Client email", 34)]
    ws, row = sheet("Emails", columns), 0
    for i in found:
        if i["state"] not in states:
            continue
        row += 1
        ws.write_number(row, 0, row, text)
        # write_string never turns a subject like =1+1 into a formula.
        for col, value, style in ((1, items.STATES[i["state"]], color[i["state"]]), (2, name(i["owner"]), text),
                                  (3, client(i), text), (4, (i["subject"] or "(no subject)")[:500], text),
                                  (9, i["company"], text), (10, i["kind"].title(), text), (11, i["client"], text)):
            ws.write_string(row, col, value, style)
        ws.write_number(row, 6, hours(i["seconds"]), number)
        for col, ts in ((5, i["received"]), (7, items.due(cfg, i)), (8, i["ended"])):
            date(ws, row, col, ts)
    ws.autofilter(0, 0, max(row, 1), len(columns) - 1)

    ws = sheet("Totals by staff", [("Staff", 30), ("Company", 14), ("No reply", 11), ("Answered late", 15),
                                   ("Still waiting", 14), ("Answered on time", 18),
                                   ("Average reply, office hours", 28), ("Score", 9)])
    rows = [(name(r["owner"]), r["company"], r) for r in items.by_staff(found)]
    for n, (who, company, r) in enumerate([*rows, ("Total", "", items.tally(found))], 1):
        ws.write_string(n, 0, who, text)
        ws.write_string(n, 1, company, text)
        for col, k in ((2, "missed"), (3, "late"), (4, "wait"), (5, "ontime")):
            ws.write_number(n, col, r[k], text)
        if r["average"] is not None:
            ws.write_number(n, 6, hours(r["average"]), number)
        if r["score"] is not None:
            ws.write_number(n, 7, r["score"] / 100, score)
    book.close()
    return out.getvalue()


def pdf(cfg, found, states, name, title, period, scope, app_name, now, logo=None):
    from fpdf import FPDF

    def moment(ts):
        return f"{datetime.fromtimestamp(ts, cfg.clock.tz):%b %d, %Y, %I:%M %p}".replace(" 0", " ")

    class Report(FPDF):
        def footer(self):
            self.set_y(-14)
            self.set_font("Inter", "", 8)
            self.set_text_color(*MUTED)
            self.cell(0, 6, f"{app_name}, made {moment(now)}")
            self.set_x(self.l_margin)
            self.cell(0, 6, f"Page {self.page_no()} of {{nb}}", align="R")

    p = Report(format="A4")
    p.set_title(f"{title}, {period}")
    p.add_font("Inter", "", FONTS / "inter-400.ttf")
    p.add_font("Inter", "B", FONTS / "inter-600.ttf")
    glyphs = p.fonts["inter"].cmap
    p.set_margins(16, 16)
    p.set_auto_page_break(True, 18)
    p.add_page()

    def clean(value):
        return "".join(c if ord(c) in glyphs else " " if c.isspace() else "?" for c in value)

    def write(value, size=10, bold=False, color=INK, height=5.5, width=0):
        p.set_font("Inter", "B" if bold else "", size)
        p.set_text_color(*color)
        p.multi_cell(width, height, clean(value), align="L", new_x="LMARGIN", new_y="NEXT")

    p.set_fill_color(*NAVY)
    p.rect(0, 0, p.w, 30, "F")
    if logo:
        p.image(logo, 16, 5, h=20)
    p.set_xy(16, 10)
    p.set_font("Inter", "B", 11)
    p.set_text_color(255, 255, 255)
    p.cell(0, 5, clean(app_name), align="R", new_x="LMARGIN", new_y="NEXT")
    p.set_font("Inter", "", 9)
    p.cell(0, 5, clean(scope), align="R")
    p.set_xy(16, 40)
    write(title, 18, True, height=9)
    write(period, 10, color=MUTED)
    p.ln(3)
    write(summary(items.tally(found)), 11, True)
    p.ln(5)

    write("By staff", 12, True, height=7)
    widths = (62, 24, 18, 18, 18, 18, 20)

    def line(cells, bold=False, color=INK):
        if p.get_y() > p.h - 26:
            p.add_page()
        p.set_font("Inter", "B" if bold else "", 9)
        p.set_text_color(*color)
        p.set_draw_color(*LINE)
        for w, value in zip(widths, cells):
            value = clean(str(value))
            while p.get_string_width(value) > w - 2:
                value = value[:-1]
            p.cell(w, 7, value, border="B")
        p.ln(7)

    line(("Staff", "Company", "No reply", "Late", "Waiting", "On time", "Score"), True, MUTED)
    for r in items.by_staff(found):
        line((name(r["owner"]), r["company"], r["missed"], r["late"], r["wait"], r["ontime"],
              "None" if r["score"] is None else f"{r['score']}%"))
    if not found:
        write("No email in these dates.", color=MUTED)
    p.ln(3)
    write("Score is the share answered on time. Emails still waiting do not count yet.", 8, color=MUTED, height=4.5)
    left = PDF_EMAILS
    for state in ("missed", "late", "wait"):
        rows = [i for i in found if i["state"] == state] if state in states else []
        if not rows:
            continue
        if p.get_y() > p.h - 50:
            p.add_page()
        p.ln(5)
        write(f"{items.STATES[state]} ({len(rows)})", 12, True, height=8)
        rgb = tuple(int(COLORS[state][n:n + 2], 16) for n in (1, 3, 5))
        for i in rows[:left]:
            if p.get_y() > p.h - 40:
                p.add_page()
            p.set_draw_color(*LINE)
            p.line(16, p.get_y(), p.w - 16, p.get_y())
            p.ln(1.5)
            write(client(i)[:90], 10, True)
            write((i["subject"] or "(no subject)")[:200], 9, height=4.8)
            write(f"{name(i['owner'])}, {i['company']}. Received {moment(i['received'])}.", 9, color=MUTED, height=4.8)
            write(f"{items.STATES[state]}, {hours(i['seconds']):g} office hours", 9, True, rgb, 4.8)
            p.ln(1.5)
        if len(rows) > left:
            write(f"{len(rows) - left} more. The Excel file has the full list.", 9, color=MUTED)
        left = max(0, left - len(rows))
    return bytes(p.output())


def summary(t):
    return f"{t['missed']} with no reply, {t['late']} answered late, {t['ontime']} on time, {t['wait']} still waiting."
