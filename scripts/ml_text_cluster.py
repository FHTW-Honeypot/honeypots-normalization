"""
Text-Only Clustering and New Behavior Over Time (InnoLab 3, Sprint 4 and 5)
==========================================================================
Answers two questions of the project plan with the output of ml_features.py:

  F2 (Sprint 4): Does clustering find our behavior categories WITHOUT knowing our rules?
      Input is only the bag of command words of a session (no intent tags, no SSH client, no timing).
      K-Means (k = 2 to 30) and DBSCAN, compared with the rule categories of ml_profiles.py.
  F3 (Sprint 5): How much really new behavior appears over time?
      Models see the first 70 % of the sessions (by time). Every later session is checked:
      known behavior, new mix of known command words, variant of a known behavior, or really new.

Unit: a "word family" = all sessions with the same set of command words. The order of the commands
does not matter, so a bot that shuffles its commands is one family, not hundreds.
Every family counts once when the models are fitted, so three big bot scripts cannot decide the result.

Requires: pip install pandas scikit-learn matplotlib

Usage:
    python scripts/ml_text_cluster.py                                     # Sprint 3 sample
    python scripts/ml_text_cluster.py --features scripts-out/ml_full/session_features.csv --out scripts-out/ml_full

Outputs (in --out):
    text_cluster_report.md        readable tables for the documentation
    text_cluster_summary.json     key numbers for the presentation page
    text_families.csv             one row per word family with cluster, category and novelty class
    text_k_selection.png          silhouette and agreement with the rules for every k
    text_clusters_vs_categories.png   which category ends up in which cluster
    text_families_map.png         2D map of the families (t-SNE), colour = rule category
    novelty_over_time.png         new word families per week, and novelty classes in the test period
"""
import argparse
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.cluster import DBSCAN, KMeans  # noqa: E402
from sklearn.decomposition import TruncatedSVD  # noqa: E402
from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402
from sklearn.manifold import TSNE  # noqa: E402
from sklearn.metrics import adjusted_rand_score, homogeneity_completeness_v_measure, silhouette_score  # noqa: E402
from sklearn.metrics.pairwise import cosine_similarity  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ml_features import bag_of_words  # noqa: E402
from ml_profiles import CATEGORIES, LABEL, category, md_table, short  # noqa: E402

TRAIN_SHARE = 0.7
SEED = 42
K_MAX = 30                      # plan: k from 2 to 30
MIN_FAMILIES_PER_CLUSTER = 3    # k is also capped at families / 3, so clusters are not single families
K_RULES = 6                     # number of rule categories with commands, for a direct comparison
DBSCAN_EPS = (0.2, 0.3, 0.4, 0.5)
DBSCAN_MIN_FAMILIES = 3
NEW_SIMILARITY = 0.5            # below this cosine similarity to every known family, behavior is "really new"
NOVELTY = ["known behavior", "new mix of known words", "variant of known behavior", "really new"]
# Reference palette of the dataviz guideline, fixed order; "Other" is grey
CAT_COLORS = dict(zip([c for c, _ in CATEGORIES],
                      ["#6a4ce2", "#ec4647", "#f47230", "#f2a600", "#257de0", "#00b894", "#999999"]))
NOVELTY_COLORS = dict(zip(NOVELTY, ["#cce3fd", "#84b9f3", "#2370cd", "#ec4647"]))


def load(path):
    df = pd.read_csv(path, keep_default_na=False, dtype={"session_id": str, "src_ip": str})
    if "cmd_words" not in df:  # exports before Sprint 5 have no bag-of-words column
        df["cmd_words"] = df["behavior"].map(bag_of_words)
    df["cmd_words"] = df["cmd_words"].replace("", "<EMPTY>")
    df["category"] = df.apply(category, axis=1)
    return df.sort_values("start").reset_index(drop=True)


def word_families(df):
    """One row per set of command words: sessions, IPs, first day, main category and the most common command text."""
    g = df.groupby("cmd_words", sort=False)
    return pd.DataFrame({
        "sessions": g.size(),
        "ips": g["src_ip"].nunique(),
        "first_seen": g["start"].min(),
        "category": g["category"].agg(lambda s: s.value_counts().index[0]),
        "example": g["behavior"].agg(lambda s: s.value_counts().index[0]),
    })


def purity_table(fam, labels, sessions_by_label):
    rows = []
    for c in sorted(set(labels)):
        f = fam[labels == c]
        by_cat = f.groupby("category").sessions.sum().sort_values(ascending=False)
        rows.append({"cluster": c, "families": len(f), "sessions": int(f.sessions.sum()),
                     "category": by_cat.index[0],
                     "session_purity": by_cat.iloc[0] / f.sessions.sum(),
                     "family_purity": f.category.value_counts().iloc[0] / len(f),
                     "family_category": f.category.value_counts().index[0],
                     "categories": f.category.nunique(),
                     "example": f.sort_values("sessions").example.iloc[-1]})
    return pd.DataFrame(rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    root = Path(__file__).resolve().parent.parent / "scripts-out"
    ap.add_argument("--features", default=str(root / "ml" / "session_features.csv"))
    ap.add_argument("--out", default=str(root / "ml_text"), help="output folder (default: %(default)s)")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    df = load(args.features)
    cut = int(len(df) * TRAIN_SHARE)
    train, test = df.iloc[:cut].copy(), df.iloc[cut:].copy()
    cut_day = test.start.iloc[0][:10]
    print(f"Sessions {len(df):,}: train {len(train):,} until {cut_day}, test {len(test):,}")

    # ---------- F2: fit on the word families of the training period, each family once ----------
    fam = word_families(train)
    vec = TfidfVectorizer(token_pattern=r"\S+", lowercase=False).fit(fam.index)
    X = vec.transform(fam.index)  # rows are L2-normalised, so K-Means distances follow the cosine distance
    terms = vec.get_feature_names_out()
    print(f"Word families in train: {len(fam):,}, vocabulary {len(terms):,} words")

    ks, models = [], {}
    for k in range(2, max(3, min(K_MAX, len(fam) // MIN_FAMILIES_PER_CLUSTER)) + 1):
        km = KMeans(n_clusters=k, n_init=10, random_state=SEED).fit(X)
        models[k] = km
        ks.append({"k": k, "silhouette": silhouette_score(X, km.labels_, metric="cosine"),
                   "ari_families": adjusted_rand_score(fam.category, km.labels_)})
    ks = pd.DataFrame(ks)
    best_k = int(ks[ks.k >= 3].sort_values("silhouette").k.iloc[-1])
    session_fam = train.cmd_words

    def summary_for(k):
        lab = models[k].labels_
        lab_by_fam = pd.Series(lab, index=fam.index)
        sess_lab = session_fam.map(lab_by_fam)
        hom, comp, _ = homogeneity_completeness_v_measure(fam.category, lab)
        return {"k": k, "silhouette": float(ks.set_index("k").loc[k, "silhouette"]),
                "homogeneity": hom, "completeness": comp,
                "ari_families": adjusted_rand_score(fam.category, lab),
                "ari_sessions": adjusted_rand_score(train.category, sess_lab),
                "purity": purity_table(fam, lab, sess_lab)}

    best, six = summary_for(best_k), summary_for(K_RULES)
    best["purity"]["top_words"] = [top_terms(models[best_k], terms, c) for c in best["purity"].cluster]
    fam["kmeans"] = models[best_k].labels_
    print(f"K-Means best k = {best_k} (silhouette {best['silhouette']:.3f}), ARI families {best['ari_families']:.2f}, "
          f"sessions {best['ari_sessions']:.2f}")

    db_rows = []
    for eps in DBSCAN_EPS:
        lab = DBSCAN(eps=eps, min_samples=DBSCAN_MIN_FAMILIES, metric="cosine").fit(X).labels_
        clustered = lab != -1
        db_rows.append({"eps": eps, "clusters": len(set(lab) - {-1}), "noise_families": int((~clustered).sum()),
                        "noise_sessions": int(fam.sessions[~clustered].sum()),
                        "ari": adjusted_rand_score(fam.category[clustered], lab[clustered]) if clustered.sum() > 1 else float("nan")})
        if eps == 0.3:
            fam["dbscan"] = lab
    db = pd.DataFrame(db_rows)

    # ---------- F3: check every later session against what the model knows ----------
    tfam = word_families(test)
    vocab = set(vec.vocabulary_)
    tfam["unknown_words"] = [sum(w not in vocab for w in s.split()) for s in tfam.index]
    Xt = vec.transform(tfam.index)
    sim = cosine_similarity(Xt, X)
    tfam["max_similarity"] = sim.max(axis=1)
    tfam["nearest_known"] = fam.index[sim.argmax(axis=1)]
    tfam["kmeans"] = models[best_k].predict(Xt)
    seen = tfam.index.isin(fam.index)
    tfam["novelty"] = np.select(
        [seen, tfam.unknown_words == 0, tfam.max_similarity >= NEW_SIMILARITY],
        NOVELTY[:3], default=NOVELTY[3])
    test["novelty"] = test.cmd_words.map(tfam.novelty)
    nov = test.groupby("novelty").agg(sessions=("src_ip", "size"), ips=("src_ip", "nunique"))
    nov["families"] = tfam.novelty.value_counts()
    nov = nov.reindex(NOVELTY).fillna(0).astype(int)
    really_new = tfam[tfam.novelty == "really new"].sort_values("sessions", ascending=False)
    print("Test sessions by novelty:", nov.sessions.to_dict())

    # new word families per week over the whole period (first time a set of command words appears)
    allfam = word_families(df)
    allfam["week"] = pd.to_datetime(allfam.first_seen.str[:10]).dt.to_period("W-SUN").dt.start_time
    weekly = allfam.groupby("week").agg(new_families=("sessions", "size"), their_sessions=("sessions", "sum"))
    df["week"] = pd.to_datetime(df.start.str[:10]).dt.to_period("W-SUN").dt.start_time
    weekly["all_sessions"] = df.groupby("week").size()
    weekly_test = test.assign(week=df.week.iloc[cut:].to_numpy()).pivot_table(
        index="week", columns="novelty", values="src_ip", aggfunc="size", fill_value=0).reindex(columns=NOVELTY, fill_value=0)

    # ---------- outputs ----------
    fam_out = pd.concat([fam.assign(split="train", novelty="known behavior"),
                         tfam[~seen].assign(split="test_only")])
    fam_out.to_csv(out / "text_families.csv", index_label="cmd_words")
    plot_k(ks, best_k, out)
    plot_heatmap(fam, best_k, out)
    plot_map(X, fam, out)
    plot_novelty(weekly, weekly_test, cut_day, out)

    names = [c for c, _ in CATEGORIES]
    summary = {
        "sessions": len(df), "train_sessions": len(train), "test_sessions": len(test),
        "period": [df.start.iloc[0][:10], df.start.iloc[-1][:10]], "cut_day": cut_day,
        "ips": int(df.src_ip.nunique()), "behavior_families": int(df.behavior.nunique()),
        "word_families": int(df.cmd_words.nunique()), "train_word_families": len(fam),
        "vocabulary": len(terms), "best_k": best_k,
        "kmeans": {str(s["k"]): {"silhouette": round(s["silhouette"], 3), "ari_families": round(s["ari_families"], 3),
                                 "ari_sessions": round(s["ari_sessions"], 3),
                                 "homogeneity": round(s["homogeneity"], 3), "completeness": round(s["completeness"], 3),
                                 "clusters_over_90pct_family_purity": int((s["purity"].family_purity >= 0.9).sum())}
                   for s in (best, six)},
        "k_selection": ks.round(4).to_dict("records"),
        "dbscan": db.round(3).to_dict("records"),
        "categories": {LABEL[c]: int((df.category == c).sum()) for c in names},
        "novelty": {k: {"sessions": int(v.sessions), "families": int(v.families), "ips": int(v.ips)} for k, v in nov.iterrows()},
        "really_new_examples": [{"sessions": int(r.sessions), "ips": int(r.ips), "first_seen": r.first_seen[:10],
                                 "category": LABEL[r.category], "similarity": round(float(r.max_similarity), 2),
                                 "example": r.example[:300]} for _, r in really_new.head(10).iterrows()],
        "weekly": [{"week": str(w.date()), "new_families": int(r.new_families), "their_sessions": int(r.their_sessions),
                    "all_sessions": int(r.all_sessions)} for w, r in weekly.iterrows()],
        "weekly_test": [{"week": str(w.date()), **{k: int(v) for k, v in r.items()}} for w, r in weekly_test.iterrows()],
        "test_category_other": int((test.category == "other").sum()),
    }
    (out / "text_cluster_summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    write_report(out, df, train, test, fam, ks, best, six, db, nov, really_new, weekly, summary)
    print(f"Done. Results in {out}")


def top_terms(km, terms, c, n=6):
    order = np.argsort(km.cluster_centers_[c])[::-1][:n]
    return ", ".join(terms[i] for i in order)


def write_report(out, df, train, test, fam, ks, best, six, db, nov, really_new, weekly, s):
    L = ["# Text-Only Clustering and New Behavior Over Time", "",
         f"- Input: {len(df):,} Cowrie command sessions ({s['period'][0]} to {s['period'][1]}), {s['ips']:,} source IPs",
         f"- Time-based split: first {TRAIN_SHARE:.0%} of sessions for training ({len(train):,}), "
         f"the rest for testing ({len(test):,}, from {s['cut_day']})",
         f"- Unit: word family = sessions with the same set of command words. {s['word_families']:,} word families "
         f"in total ({s['behavior_families']:,} behavior families with command order), {len(fam):,} in training",
         "- Features: only the command words (TF-IDF, no order). No intent tags, no SSH client, no timing.",
         "- Every family counts once when the models are fitted.",
         "- Generated by `python scripts/ml_text_cluster.py` (reads the CSV export only)", "",
         "## 1. K-Means: choosing k", "",
         f"Best silhouette for k >= 3: **k = {best['k']}**. ARI = Adjusted Rand Index against the rule categories "
         "(1 = same grouping, 0 = random). It is only reported, k is chosen by silhouette.", ""]
    L += md_table(["k", "Silhouette (cosine)", "ARI families"],
                  [[r.k, f"{r.silhouette:.3f}", f"{r.ari_families:.2f}"] for r in ks.itertuples()], ["---:", "---:", "---:"])
    L += ["", "## 2. Agreement with the rule categories", ""]
    L += md_table(["Model", "Silhouette", "ARI (families, each once)", "ARI (sessions)", "Homogeneity", "Completeness",
                   "Clusters with >= 90% family purity"],
                  [[f"K-Means k = {x['k']}" + (" (best silhouette)" if x is best else " (= number of categories)"),
                    f"{x['silhouette']:.3f}", f"{x['ari_families']:.2f}", f"{x['ari_sessions']:.2f}",
                    f"{x['homogeneity']:.2f}", f"{x['completeness']:.2f}",
                    f"{int((x['purity'].family_purity >= 0.9).sum())} of {x['k']}"] for x in (best, six)],
                  [":---", "---:", "---:", "---:", "---:", "---:", "---:"])
    L += ["", "Homogeneity = each cluster holds only one category (1 = always). Completeness = each category ends up "
          "in only one cluster (1 = always). Both on families, each counted once."]
    L += ["", f"## 3. The {best['k']} clusters (k = {best['k']})", "",
          "Top words = words with the highest weight in the cluster centre."]
    L += [""]
    rows = []
    for r in best["purity"].itertuples():
        top = r.top_words
        # purity on families can point to another category than the session majority, so name it then
        fam_pur = f"{r.family_purity:.0%}" + ("" if r.family_category == r.category
                                             else f" ({LABEL[r.family_category]})")
        rows.append([r.cluster, r.families, f"{r.sessions:,}", LABEL[r.category], fam_pur,
                     f"{r.session_purity:.0%}", r.categories, f"`{short(top, 70)}`", f"`{short(r.example, 70)}`"])
    L += md_table(["Cluster", "Families", "Sessions", "Main category", "Family purity", "Session purity",
                   "Categories", "Top words", "Biggest family"], rows,
                  ["---:", "---:", "---:", ":---", "---:", "---:", "---:", ":---", ":---"])
    L += ["", "Main category = category with the most sessions. Family purity = share of the most common "
              "category among the families, named in brackets when it is not the main category."]
    ct = pd.crosstab(fam.category, fam.kmeans).reindex(index=[c for c, _ in CATEGORIES], fill_value=0)
    L += ["", "Families per category and cluster:", ""]
    L += md_table(["Category \\ Cluster"] + [str(c) for c in ct.columns],
                  [[LABEL[c]] + [str(v) if v else "." for v in ct.loc[c]] for c in ct.index],
                  [":---"] + ["---:"] * len(ct.columns))
    L += ["", "## 4. DBSCAN (cosine distance, at least 3 families per dense region)", ""]
    L += md_table(["eps", "Clusters", "Noise families", "Noise sessions", "ARI (clustered families)"],
                  [[r.eps, r.clusters, r.noise_families, f"{r.noise_sessions:,}", f"{r.ari:.2f}"] for r in db.itertuples()],
                  ["---:"] * 5)
    L += ["", "## 5. New behavior in the test period", "",
          "| Class | Rule |", "|:---|:---|",
          "| known behavior | the same set of command words was seen in training |",
          "| new mix of known words | new set, but every word was seen in training (for example a bot that picks other commands from its pool) |",
          f"| variant of known behavior | contains new words, cosine similarity to the closest known family >= {NEW_SIMILARITY} |",
          f"| really new | contains new words and is not similar to any known family (similarity < {NEW_SIMILARITY}) |", ""]
    rows = [[k, f"{r.sessions:,}", f"{r.sessions / len(test):.2%}", f"{r.families:,}", f"{r.ips:,}"] for k, r in nov.iterrows()]
    L += md_table(["Class", "Test sessions", "Share", "Families", "IPs"], rows, [":---", "---:", "---:", "---:", "---:"])
    cat_nov = pd.crosstab(test.category, test.novelty).reindex(index=[c for c, _ in CATEGORIES], columns=NOVELTY, fill_value=0)
    L += ["", "Test sessions per category and class:", ""]
    L += md_table(["Category"] + NOVELTY, [[LABEL[c]] + [f"{v:,}" for v in cat_nov.loc[c]] for c in cat_nov.index],
                  [":---"] + ["---:"] * len(NOVELTY))
    L += ["", f"Test sessions that no rule covers (category Other): {s['test_category_other']:,}.", "",
          "Really new families, biggest first:", ""]
    for _, r in really_new.head(10).iterrows():
        L.append(f"- {int(r.sessions):,} sessions, {int(r.ips)} IPs, first {r.first_seen[:10]}, {LABEL[r.category]}, "
                 f"similarity {r.max_similarity:.2f}: `{short(r.example, 160)}`")
    L += ["", "## 6. New word families per week (whole period)", ""]
    L += md_table(["Week (Monday)", "New families", "Sessions of these families (whole period)", "All sessions that week"],
                  [[str(w.date()), int(r.new_families), f"{int(r.their_sessions):,}", f"{int(r.all_sessions):,}"]
                   for w, r in weekly.iterrows()], [":---", "---:", "---:", "---:"])
    L += ["", "*Clusters and categories are groups of similar behavior, not proof that the same actor is behind them. "
          "The rule categories are a transparent baseline, not ground truth.*"]
    (out / "text_cluster_report.md").write_text("\n".join(L) + "\n", encoding="utf-8")


def plot_k(ks, best_k, out):
    fig, ax = plt.subplots(1, 2, figsize=(10, 3.6))
    ax[0].plot(ks.k, ks.silhouette, "o-", color="#257de0", lw=2, ms=4)
    ax[0].axvline(best_k, ls="--", c="grey", lw=0.8)
    ax[0].set(title="Silhouette (higher = clearer clusters)", xlabel="k")
    ax[1].plot(ks.k, ks.ari_families, "o-", color="#f47230", lw=2, ms=4)
    ax[1].axvline(best_k, ls="--", c="grey", lw=0.8)
    ax[1].set(title="Agreement with rule categories (ARI, families)", xlabel="k", ylim=(0, 1))
    for a in ax:
        a.grid(alpha=0.3)
        a.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(out / "text_k_selection.png", dpi=150)
    plt.close(fig)


def plot_heatmap(fam, k, out):
    names = [c for c, _ in CATEGORIES if (fam.category == c).any()]
    ct = pd.crosstab(fam.category, fam.kmeans).reindex(index=names, columns=range(k), fill_value=0)
    fig, ax = plt.subplots(figsize=(1.2 + 0.42 * k, 0.6 + 0.45 * len(names)))
    ax.imshow(np.log1p(ct.to_numpy()), cmap="Blues", aspect="auto")
    for i in range(len(names)):
        for j in range(k):
            v = ct.iat[i, j]
            if v:
                ax.text(j, i, str(v), ha="center", va="center", fontsize=7,
                        color="white" if np.log1p(v) > 0.6 * np.log1p(ct.to_numpy().max()) else "#191919")
    ax.set_xticks(range(k), [str(c) for c in range(k)], fontsize=8)
    ax.set_yticks(range(len(names)), [LABEL[c] for c in names], fontsize=8)
    ax.set(xlabel="Text-only K-Means cluster", title="Word families per rule category and cluster")
    fig.tight_layout()
    fig.savefig(out / "text_clusters_vs_categories.png", dpi=150)
    plt.close(fig)


def plot_map(X, fam, out):
    n_comp = max(2, min(50, X.shape[1] - 1, X.shape[0] - 1))
    dense = TruncatedSVD(n_components=n_comp, random_state=SEED).fit_transform(X)
    pts = TSNE(n_components=2, perplexity=max(2, min(30, (len(fam) - 1) // 3)), random_state=SEED,
               init="pca", metric="cosine").fit_transform(dense)
    fig, ax = plt.subplots(figsize=(9, 6))
    for c, _ in CATEGORIES:
        m = (fam.category == c).to_numpy()
        if m.any():
            ax.scatter(pts[m, 0], pts[m, 1], s=10 + 14 * np.log1p(fam.sessions[m]), c=CAT_COLORS[c], alpha=0.7,
                       edgecolors="white", linewidths=0.5,
                       label=f"{LABEL[c]} ({m.sum()} families, {int(fam.sessions[m].sum()):,} sessions)")
    ax.set(xticks=[], yticks=[], title="Word families of the training period (t-SNE of the command words), "
                                       "colour = rule category, size = sessions")
    ax.title.set_fontsize(9)
    ax.legend(fontsize=7, loc="center left", bbox_to_anchor=(1.01, 0.5), markerscale=0.7)
    fig.tight_layout()
    fig.savefig(out / "text_families_map.png", dpi=150)
    plt.close(fig)


def plot_novelty(weekly, weekly_test, cut_day, out):
    fig, ax = plt.subplots(1, 2, figsize=(11, 3.8))
    x = [w.strftime("%m-%d") for w in weekly.index]
    ax[0].bar(x, weekly.new_families, color="#257de0", width=0.7)
    ax[0].set(title="New sets of command words per week", ylabel="new word families")
    ax[0].tick_params(axis="x", rotation=60, labelsize=7)
    xt = [w.strftime("%m-%d") for w in weekly_test.index]
    bottom = np.zeros(len(weekly_test))
    for k in NOVELTY:
        ax[1].bar(xt, weekly_test[k], bottom=bottom, color=NOVELTY_COLORS[k], width=0.7, label=k,
                  edgecolor="white", linewidth=1)
        bottom += weekly_test[k].to_numpy()
    ax[1].set(title=f"Test period (from {cut_day}): sessions per week", ylabel="sessions")
    ax[1].tick_params(axis="x", rotation=60, labelsize=7)
    ax[1].legend(fontsize=7)
    for a in ax:
        a.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(out / "novelty_over_time.png", dpi=150)
    plt.close(fig)


if __name__ == "__main__":
    main()
