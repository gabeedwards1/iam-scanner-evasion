"""Build docs/report.md as a Word file with the figures embedded, for upload to Google Docs.

Google Docs keeps column widths and row settings from a .docx, which it ignores in HTML.
Usage: python3 docs/build_report_docx.py <out.docx>
"""
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import markdown
from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[1]
PAGE_WIDTH = 6.5  # inches inside 1-inch margins
BODY_FONT, CODE_FONT = "Arial", "Courier New"

# Column widths in percent of the page, keyed by each table's first header cell
# (or "first header/number of columns" when two tables share a first header).
WIDTHS = {
    "Feedback": [42, 58],
    "Check/4": [17, 14, 31, 38],
    "Check/3": [40, 30, 30],
    "Output": [42, 58],
    "Level": [18, 70, 12],
    "Base case": [30, 70],
    "Operator": [22, 12, 12, 54],
    "Mode": [12, 24, 34, 30],
    "Scanner": [12, 38, 22, 28],
    "Op": [6, 34, 20, 12, 12, 16],
}


def shade(element, fill):
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), fill)
    element.append(shd)


def add_inline(par, el, bold=False, italic=False, code=False, size=None):
    """Add el's text and children to par as runs, keeping bold, italic, and code formatting."""
    def run(text, b, i, c):
        if not text:
            return
        r = par.add_run(text)
        r.bold, r.italic = b or None, i or None
        if c:
            r.font.name = CODE_FONT
        if size:
            r.font.size = Pt(size)

    run(el.text, bold, italic, code)
    for child in el:
        add_inline(par, child,
                   bold or child.tag == "strong",
                   italic or child.tag == "em",
                   code or child.tag == "code",
                   size)
        run(child.tail, bold, italic, code)


def new_list_num(doc):
    """A fresh numbering instance for 'List Number' that restarts at 1."""
    numbering = doc.part.numbering_part.numbering_definitions._numbering
    style_num_id = doc.styles["List Number"].element.pPr.numPr.numId.val
    abstract_id = numbering.num_having_numId(style_num_id).abstractNumId.val
    num = numbering.add_num(abstract_id)
    num.add_lvlOverride(ilvl=0).add_startOverride(1)
    return num.numId


def add_list(doc, el, level=1):
    ordered = el.tag == "ol"
    num_id = new_list_num(doc) if ordered else None
    items = [li for li in el if li.tag == "li"]
    style = ("List Number" if ordered else "List Bullet") + ("" if level == 1 else f" {level}")
    for n, li in enumerate(items):
        p = doc.add_paragraph(style=style)
        if num_id is not None:
            num_pr = p._p.get_or_add_pPr().get_or_add_numPr()
            num_pr.get_or_add_ilvl().val = 0
            num_pr.get_or_add_numId().val = num_id
        nested = [c for c in li if c.tag in ("ul", "ol")]
        inner = li.find("p")
        if inner is None:
            # inline content of the item, without any nested list
            inner = ET.Element("li")
            inner.text = li.text
            for c in li:
                if c.tag not in ("ul", "ol"):
                    inner.append(c)
        add_inline(p, inner)
        last = n == len(items) - 1
        p.paragraph_format.space_after = Pt(8 if last and level == 1 and not nested else 3)
        for sub in nested:
            add_list(doc, sub, level + 1)


def add_table(doc, el):
    rows = el.findall(".//tr")
    header = [c for c in rows[0]]
    first = "".join(header[0].itertext()).strip()
    pct = WIDTHS.get(f"{first}/{len(header)}") or WIDTHS.get(first) or [100 / len(header)] * len(header)
    table = doc.add_table(rows=len(rows), cols=len(header))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.LEFT
    table.autofit = False
    for col, p in zip(table._tbl.tblGrid.findall(qn("w:gridCol")), pct):
        col.set(qn("w:w"), str(int(PAGE_WIDTH * 1440 * p / 100)))
    for r, tr in enumerate(rows):
        row = table.rows[r]
        tr_pr = row._tr.get_or_add_trPr()
        tr_pr.append(OxmlElement("w:cantSplit"))
        if r == 0:
            tr_pr.append(OxmlElement("w:tblHeader"))
        for c, cell_el in enumerate(tr):
            cell = row.cells[c]
            cell.width = Inches(PAGE_WIDTH * pct[c] / 100)
            p = cell.paragraphs[0]
            p.paragraph_format.space_after = Pt(0)
            add_inline(p, cell_el, bold=(r == 0), size=9.5)
            if r == 0:
                shade(cell._tc.get_or_add_tcPr(), "EFEFEF")
    doc.add_paragraph().paragraph_format.space_after = Pt(4)


def add_code(doc, el):
    text = "".join(el.itertext()).rstrip("\n")
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(8)
    shade(p._p.get_or_add_pPr(), "F6F6F6")
    for i, line in enumerate(text.split("\n")):
        r = p.add_run(line)
        r.font.name, r.font.size = CODE_FONT, Pt(8.5)
        if i < len(text.split("\n")) - 1:
            r.add_break()


def main(out):
    html = markdown.markdown((ROOT / "docs" / "report.md").read_text(), extensions=["tables", "fenced_code"])
    root = ET.fromstring(f"<root>{html}</root>")

    doc = Document()
    for s in doc.sections:
        s.left_margin = s.right_margin = s.top_margin = s.bottom_margin = Inches(1)
    normal = doc.styles["Normal"]
    normal.font.name, normal.font.size = BODY_FONT, Pt(11)
    normal.paragraph_format.space_after = Pt(8)
    for name, size in [("Title", 22), ("Heading 1", 16), ("Heading 2", 13)]:
        st = doc.styles[name]
        st.font.name, st.font.size = BODY_FONT, Pt(size)
        st.font.color.rgb = RGBColor(0x19, 0x19, 0x19)
        st.paragraph_format.keep_with_next = True
        st.paragraph_format.space_before = Pt(14 if name != "Title" else 0)
        st.paragraph_format.space_after = Pt(6)

    heading = {"h1": "Title", "h2": "Heading 1", "h3": "Heading 2"}
    counts = {"tables": 0, "images": 0}
    for el in root:
        if el.tag in heading:
            add_inline(doc.add_paragraph(style=heading[el.tag]), el)
        elif el.tag in ("ul", "ol"):
            add_list(doc, el)
        elif el.tag == "table":
            add_table(doc, el)
            counts["tables"] += 1
        elif el.tag == "pre":
            add_code(doc, el)
        elif el.tag == "p" and el.find("img") is not None:
            p = doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.keep_with_next = True
            p.add_run().add_picture(str(ROOT / "docs" / el.find("img").get("src")), width=Inches(PAGE_WIDTH))
            counts["images"] += 1
        elif el.tag == "p":
            add_inline(doc.add_paragraph(), el)
        else:
            raise SystemExit(f"unhandled element: {el.tag}")
    doc.save(out)
    print(out, counts)


if __name__ == "__main__":
    main(sys.argv[1])
