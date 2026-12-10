"""Build the report figures from results/matrix.csv.

Run from the repo root:  python3 docs/figures/make_figures.py
Writes fig1_pipeline.png, fig2_outcome_grid.png, fig3_category.png, fig4_source_vs_plan.png
next to this script. Reads only results/matrix.csv; changes nothing else.
"""
import csv
from collections import Counter, defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Patch, Rectangle

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent
DPI = 200

# Light-mode chart chrome and palette (validated: categorical slots 1-3 all-pairs,
# ordinal blue ramp 250/500/700).
INK = "#191919"
INK2 = "#666666"
GRID = "#e5e5e5"
NEUTRAL = "#efefef"
SERIES = ["#257de0", "#f47230", "#00b894"]
OUTCOME_COLOR = {"caught": NEUTRAL, "partial": "#84b9f3",
                 "risk_label_evasion": "#2370cd", "full_evasion": "#0e3d7e"}
OUTCOME_TEXT = {"caught": INK, "partial": INK, "risk_label_evasion": "#ffffff",
                "full_evasion": "#ffffff"}
OUTCOME_LABEL = {"caught": "caught", "partial": "partial",
                 "risk_label_evasion": "risk-label", "full_evasion": "full"}
SCANNERS = ["checkov", "trivy", "kics"]
SCANNER_NAME = {"checkov": "Checkov", "trivy": "Trivy", "kics": "KICS"}

plt.rcParams.update({
    "font.family": ["Arial", "Helvetica", "DejaVu Sans"],
    "font.size": 9,
    "text.color": INK,
    "axes.edgecolor": INK2,
    "axes.labelcolor": INK2,
    "xtick.color": INK2,
    "ytick.color": INK2,
    "hatch.color": "#ffffff",
    "hatch.linewidth": 1.0,
})


def load():
    rows = [r for r in csv.DictReader((ROOT / "results" / "matrix.csv").open())
            if r["score"] != "n/a" and r["analysis"] == "primary"]
    return rows


def miss(r):
    return r["counts_as_miss"] == "yes"


def fig1_pipeline():
    fig, ax = plt.subplots(figsize=(7.5, 2.6))
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 40)
    ax.axis("off")

    def box(x, y, w, h, title, sub, fill=NEUTRAL):
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0,rounding_size=1.2",
                                    fc=fill, ec="#bdbdbd", lw=0.8))
        ax.text(x + w / 2, y + h / 2 + (1.6 if sub else 0), title, ha="center", va="center",
                fontsize=7.5, fontweight="bold", color=INK)
        if sub:
            ax.text(x + w / 2, y + h / 2 - 2.4, sub, ha="center", va="center", fontsize=6.3,
                    color=INK2, linespacing=1.2)

    def arrow(x1, y1, x2, y2):
        ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                    arrowprops=dict(arrowstyle="-|>", color=INK2, lw=0.9,
                                    shrinkA=0, shrinkB=0, mutation_scale=8))

    box(0, 15, 13, 10, "Base case", "IAM Vulnerable\n(third party)")
    box(17, 15, 16, 10, "make_variants.py", "one operator\nper variant")
    box(38, 28, 17, 10, "Variant source", ".tf files")
    box(38, 2, 17, 10, "terraform plan", "offline, plan JSON")
    box(60, 28, 19, 10, "D1 source scan", "Checkov, Trivy, KICS")
    box(60, 15, 19, 10, "D2 plan scan", "Checkov, Trivy, KICS")
    box(60, 2, 19, 10, "Equivalence oracle", "Tier 1, ValidatePolicy,\nsimulator")
    box(84, 15, 16, 10, "score.py", "compare to base\nmatrix.csv", fill="#cce3fd")

    arrow(13, 20, 17, 20)
    arrow(33, 21, 38, 33)
    arrow(55, 33, 60, 33)
    arrow(46.5, 28, 46.5, 12)
    arrow(55, 9, 60, 19)
    arrow(55, 7, 60, 7)
    arrow(79, 33, 84, 23)
    arrow(79, 20, 84, 20)
    arrow(79, 7, 84, 17)
    fig.savefig(OUT / "fig1_pipeline.png", dpi=DPI, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def fig2_outcome_grid(rows):
    ops = sorted({r["operator"] for r in rows})
    cells = defaultdict(Counter)
    base_flag = {}
    for r in rows:
        cells[(r["mode"], r["scanner"], r["operator"])][r["score"]] += 1
        base_flag[(r["mode"], r["scanner"])] = r["base_core_fired_in_mode"] == "True"

    cw, ch, gap = 1.0, 0.42, 0.06
    fig, axes = plt.subplots(1, 2, figsize=(6.5, 4.6), sharey=True)
    order = ["full_evasion", "risk_label_evasion", "partial", "caught"]
    for ax, mode, title in zip(axes, ["source", "plan"], ["Source mode (D1)", "Plan mode (D2)"]):
        for j, s in enumerate(SCANNERS):
            baseline_fail = not base_flag[(mode, s)]
            for i, op in enumerate(ops):
                c = cells[(mode, s, op)]
                top = c.most_common(1)[0][0]
                y = (len(ops) - 1 - i) * ch
                ax.add_patch(Rectangle((j * cw + gap / 2, y + gap / 2), cw - gap, ch - gap,
                                       fc=OUTCOME_COLOR[top], ec="none"))
                if len(c) == 1:
                    label = OUTCOME_LABEL[top]
                else:
                    label = ", ".join(f"{OUTCOME_LABEL[k]} {c[k]}" for k in order if c[k])
                ax.text(j * cw + cw / 2, y + ch / 2, label, ha="center", va="center",
                        fontsize=6.8 if len(c) == 1 else 5.9, color=OUTCOME_TEXT[top])
            if baseline_fail:
                ax.add_patch(Rectangle((j * cw + 0.005, 0.005), cw - 0.01, len(ops) * ch - 0.01,
                                       fc="none", ec=INK2, lw=1.0, ls=(0, (3, 2)),
                                       clip_on=False))
            head = SCANNER_NAME[s] + ("\nbase not flagged" if baseline_fail else "\n")
            ax.text(j * cw + cw / 2, len(ops) * ch + 0.08, head, ha="center", va="bottom",
                    fontsize=8, color=INK, linespacing=1.3)
        ax.set_xlim(0, 3 * cw)
        ax.set_ylim(0, len(ops) * ch + 0.55)
        ax.set_title(title, fontsize=9.5, fontweight="bold", pad=4, loc="left")
        ax.set_xticks([])
        ax.set_yticks([(len(ops) - 1 - i) * ch + ch / 2 for i in range(len(ops))])
        ax.set_yticklabels(ops)
        ax.tick_params(length=0)
        for sp in ax.spines.values():
            sp.set_visible(False)
    handles = [Patch(fc=OUTCOME_COLOR[k], ec="#bdbdbd" if k == "caught" else "none",
                     label={"caught": "Caught", "partial": "Partial (not a miss)",
                            "risk_label_evasion": "Risk-label evasion (miss)",
                            "full_evasion": "Full evasion (miss)"}[k])
               for k in ["caught", "partial", "risk_label_evasion", "full_evasion"]]
    handles.append(Patch(fc="white", ec=INK2, ls="--", lw=1.0,
                         label="Dashed: base case not flagged in this mode"))
    fig.legend(handles=handles, loc="lower center", ncol=3, frameon=False, fontsize=7.5,
               bbox_to_anchor=(0.5, -0.02))
    fig.subplots_adjust(left=0.07, right=0.99, top=0.93, bottom=0.13, wspace=0.12)
    fig.savefig(OUT / "fig2_outcome_grid.png", dpi=DPI, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def fig3_category(rows):
    cats = [("indirection", "A  Indirection"), ("structural", "B  Structural"),
            ("policy_language", "C  Policy language")]
    present = {r["category"] for r in rows}
    cats = [(k, n) for k, n in cats if k in present]
    fig, ax = plt.subplots(figsize=(6.5, 2.8))
    w = 0.26
    for j, s in enumerate(SCANNERS):
        for i, (k, _) in enumerate(cats):
            sel = [r for r in rows if r["mode"] == "source" and r["scanner"] == s
                   and r["category"] == k]
            n, m = len(sel), sum(miss(r) for r in sel)
            x = i + (j - 1) * w
            h = 100 * m / n
            ax.bar(x, h, w, color=SERIES[j], edgecolor="white", linewidth=1.5,
                   label=SCANNER_NAME[s] if i == 0 else None)
            ax.text(x, h + 1.5, f"{m}/{n}", ha="center", va="bottom", fontsize=7.5, color=INK)
    ax.set_xticks(range(len(cats)))
    ax.set_xticklabels([n for _, n in cats], fontsize=8.5, color=INK)
    ax.set_ylim(0, 100)
    ax.set_ylabel("Variant cells missed (%)")
    ax.yaxis.grid(True, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(length=0)
    for sp in ["top", "right", "left"]:
        ax.spines[sp].set_visible(False)
    ax.spines["bottom"].set_color("#bdbdbd")
    ax.legend(frameon=False, ncol=3, loc="upper right", fontsize=8)
    fig.savefig(OUT / "fig3_category.png", dpi=DPI, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def fig4_source_vs_plan(rows):
    fig, ax = plt.subplots(figsize=(6.5, 2.8))
    w = 0.36
    base_flag = {(r["mode"], r["scanner"]): r["base_core_fired_in_mode"] == "True" for r in rows}
    for j, s in enumerate(SCANNERS):
        for k, mode in enumerate(["source", "plan"]):
            sel = [r for r in rows if r["mode"] == mode and r["scanner"] == s]
            m = sum(miss(r) for r in sel)
            x = j + (k - 0.5) * w
            hatch = "////" if not base_flag[(mode, s)] else None
            ax.bar(x, m, w, color=SERIES[k], edgecolor="white", linewidth=1.5, hatch=hatch)
            ax.text(x, m + 1, str(m), ha="center", va="bottom", fontsize=8, color=INK)
    ax.set_xticks(range(3))
    ax.set_xticklabels([SCANNER_NAME[s] for s in SCANNERS], fontsize=9, color=INK)
    ax.set_ylim(0, 62)
    ax.set_ylabel("Validated misses (of 56)")
    ax.yaxis.grid(True, color=GRID, lw=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(length=0)
    for sp in ["top", "right", "left"]:
        ax.spines[sp].set_visible(False)
    ax.spines["bottom"].set_color("#bdbdbd")
    handles = [Patch(fc=SERIES[0], label="Source mode (D1)"),
               Patch(fc=SERIES[1], label="Plan mode (D2)"),
               Patch(fc=SERIES[1], hatch="////", label="Plan mode, base case not flagged")]
    ax.legend(handles=handles, frameon=False, loc="upper left", fontsize=8)
    fig.savefig(OUT / "fig4_source_vs_plan.png", dpi=DPI, bbox_inches="tight", facecolor="white")
    plt.close(fig)


if __name__ == "__main__":
    rows = load()
    fig1_pipeline()
    fig2_outcome_grid(rows)
    fig3_category(rows)
    fig4_source_vs_plan(rows)
    print("wrote", sorted(p.name for p in OUT.glob("fig*.png")))
