
import csv
import json
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent.parent / "scripts-out" / "ml_full"

with open(OUT_DIR / "text_cluster_summary.json", encoding="utf-8") as f:
    summary = json.load(f)

total_test_sessions = summary["test_sessions"]

with open(OUT_DIR / "text_families.csv", encoding="utf-8") as f:
    families = list(csv.DictReader(f))

# Only unseen families containing new command words
candidates = [
    row for row in families
    if row["split"] == "test_only"
    and float(row["unknown_words"]) > 0
]

results = []

for i in range(2, 9):
    threshold = i / 10

    new_families = [
        row for row in candidates
        if float(row["max_similarity"]) < threshold
    ]

    new_sessions = sum(int(row["sessions"]) for row in new_families)
    share = new_sessions / total_test_sessions * 100

    results.append({
        "threshold": threshold,
        "really_new_families": len(new_families),
        "really_new_sessions": new_sessions,
        "share_percent": round(share, 4)
    })

# Verify the original result at threshold 0.5
baseline = next(r for r in results if r["threshold"] == 0.5)

if baseline["really_new_sessions"] != summary["novelty"]["really new"]["sessions"]:
    raise ValueError("Baseline result does not match the original analysis.")

output = OUT_DIR / "sensitivity_results.csv"

with open(output, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=results[0].keys())
    writer.writeheader()
    writer.writerows(results)

print(f"Total test sessions: {total_test_sessions:,}")
print("Baseline verification: passed\n")

print(f"{'Threshold':>10} {'Families':>10} {'Sessions':>10} {'Share':>10}")

for row in results:
    print(
        f"{row['threshold']:>10.1f} "
        f"{row['really_new_families']:>10} "
        f"{row['really_new_sessions']:>10} "
        f"{row['share_percent']:>9.4f}%"
    )

print(f"\nResults saved to: {output}")


# Visualize the sensitivity analysis
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

thresholds = [row["threshold"] for row in results]
shares = [row["share_percent"] for row in results]

fig, ax = plt.subplots(figsize=(10, 5))

ax.plot(
    thresholds, shares,
    color="#142033",
    marker="o",
    linewidth=2.2,
    markersize=7
)

ax.axvline(
    0.5,
    color="#F0A500",
    linestyle="--",
    linewidth=1.5,
    label="Original threshold (0.5)"
)

ax.scatter(
    0.5, baseline["share_percent"],
    color="#F0A500",
    s=100,
    zorder=5
)

for row in results:
    ax.annotate(
        f'{row["really_new_sessions"]}',
        (row["threshold"], row["share_percent"]),
        xytext=(0, 10),
        textcoords="offset points",
        ha="center",
        fontsize=10
    )

ax.set_title(
    "Sensitivity of Novelty Detection",
    fontsize=17,
    fontweight="bold",
    pad=16
)

ax.set_xlabel("Cosine similarity threshold")
ax.set_ylabel("Really new test sessions (%)")
ax.set_xticks(thresholds)
ax.set_ylim(-0.02, 0.55)

ax.grid(axis="y", alpha=0.2)
ax.spines["top"].set_visible(False)
ax.spines["right"].set_visible(False)
ax.legend(frameon=False, loc="upper left")

fig.text(
    0.5, 0.02,
    f"Total: {total_test_sessions:,} test sessions. "
    "Point labels show session counts.",
    ha="center",
    fontsize=10,
    color="#64748B"
)

fig.tight_layout(rect=(0, 0.06, 1, 1))

plot_path = OUT_DIR / "sensitivity_plot.png"
fig.savefig(plot_path, dpi=300, bbox_inches="tight")
plt.close(fig)

print(f"Plot saved to: {plot_path}")
