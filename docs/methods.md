# Methods used in the clustering evaluation

This page explains, in plain words, the methods behind `docs/clustering_evaluation.md`.
The code is in `scripts/ml_text_cluster.py` and `scripts/ml_cluster.py`. Numbers in square brackets point to the source list at the end.

## 1. TF-IDF bag of words on command words

We turn each session into the set of command words it contains. Order and repeats are ignored (a "bag of words"). Then every word gets a TF-IDF weight [1]. A word that appears in few sessions gets a high weight. A word that appears in almost every session (for example `cd`) gets a low weight. Finally each row is L2-normalised, so it has length 1 [1]. For such rows, Euclidean distance and cosine distance rank sessions the same way, so we can treat distances as cosine distances.

Why: a bot that shuffles its commands, or repeats them, should not look like many different behaviors.

## 2. K-Means

K-Means [2] splits the data into k groups. It picks k centers, assigns each point to the nearest center, moves the centers to the group means, and repeats until nothing changes [9].

Our settings:
- k runs from 2 to 30, but never above (number of word families / 3).
- We keep the k with the best silhouette score (section 4).
- 10 random starts per k, fixed seed 42, so results can be repeated.
- A "word family" is the group of all sessions with the same set of command words. Each family counts once. Otherwise three huge bot scripts, repeated thousands of times, would dominate the result.

## 3. DBSCAN

DBSCAN [3] finds dense regions. A point belongs to a cluster if enough other points lie within a distance `eps` of it. Points in no dense region are labelled noise [9].

Our settings:
- Cosine distance.
- eps tried at 0.2, 0.3, 0.4 and 0.5.
- At least 3 families per dense region.
- Families in no dense region are "noise". We read noise as rare behavior.

Why a second algorithm: DBSCAN needs no k, and it marks outliers instead of forcing them into a cluster.

## 4. Silhouette score

The silhouette score [4] checks how well each point fits its own cluster compared with the nearest other cluster. It runs from -1 to 1. Higher means dense and well separated clusters. Values around 0 mean overlapping clusters [9]. We use the mean over all families to choose k for K-Means. We did not find a verifiable primary source for the common "strong / reasonable / weak" reading guide, so we do not use one here.

## 5. Adjusted Rand Index (ARI)

ARI [5] measures how much two groupings agree, here the clusters and our hand-written rule categories. 1 means identical. About 0 means no better than random [9]. It can be slightly negative.

We compute it two ways:
- On families, each family counted once.
- On sessions, each session counted once.

The session value can look much higher. A few scripts hold most sessions, so if the clusters match the rule categories on those scripts, the session ARI is high even when many small families disagree.

## 6. Homogeneity and completeness

These two scores [6] look at agreement from two sides. Both run from 0 to 1 [9].
- Homogeneity 1: every cluster contains only one rule category.
- Completeness 1: every rule category lands in only one cluster.

A typical result is high homogeneity and low completeness. The clusters are pure, but one category is split into several scripts, each in its own cluster. This lowers the ARI.

## 7. Time-based split

We sort sessions by time. The first 70 % are used for fitting, the last 30 % for testing. No shuffling.

Why: a random split puts near-duplicate sessions from the future into the training data. Bots repeat their scripts, so the test looks easy and results look better than they are. Security machine learning research calls this temporal bias [7] or temporal snooping [8]. Both papers report inflated results when data from the future leaks into training.

## 8. Novelty classes for test sessions

Each test session gets one of four classes:
- Known behavior: the same word set was seen in training.
- New mix of known words: the word set is new, but every word was seen before.
- Variant of known behavior: it has new words, and the cosine similarity to the closest known family is at least 0.5.
- Really new: it has new words, and the similarity is below 0.5.

The threshold 0.5 is our own choice. It is not a standard.

## Sources

1. scikit-learn developers. "Text feature extraction: Tf-idf term weighting". scikit-learn user guide. https://scikit-learn.org/stable/modules/feature_extraction.html#tfidf-term-weighting
2. S. P. Lloyd. "Least squares quantization in PCM". IEEE Transactions on Information Theory, 28(2), 129-137, 1982. https://doi.org/10.1109/TIT.1982.1056489
3. M. Ester, H.-P. Kriegel, J. Sander, X. Xu. "A density-based algorithm for discovering clusters in large spatial databases with noise". Proceedings of the 2nd International Conference on Knowledge Discovery and Data Mining (KDD-96), AAAI Press, 1996, 226-231. https://cdn.aaai.org/KDD/1996/KDD96-037.pdf
4. P. J. Rousseeuw. "Silhouettes: a graphical aid to the interpretation and validation of cluster analysis". Journal of Computational and Applied Mathematics, 20, 53-65, 1987. https://doi.org/10.1016/0377-0427(87)90125-7
5. L. Hubert, P. Arabie. "Comparing partitions". Journal of Classification, 2(1), 193-218, 1985. https://doi.org/10.1007/BF01908075
6. A. Rosenberg, J. Hirschberg. "V-Measure: A conditional entropy-based external cluster evaluation measure". Proceedings of EMNLP-CoNLL 2007, Prague, 410-420. https://aclanthology.org/D07-1043/
7. F. Pendlebury, F. Pierazzi, R. Jordaney, J. Kinder, L. Cavallaro. "TESSERACT: Eliminating Experimental Bias in Malware Classification across Space and Time". 28th USENIX Security Symposium, 2019, 729-746. https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury
8. D. Arp, E. Quiring, F. Pendlebury, A. Warnecke, F. Pierazzi, C. Wressnegger, L. Cavallaro, K. Rieck. "Dos and Don'ts of Machine Learning in Computer Security" (pitfall P3, data snooping). 31st USENIX Security Symposium, 2022, 3971-3988. https://www.usenix.org/conference/usenixsecurity22/presentation/arp
9. scikit-learn developers. "Clustering" (sections K-means, DBSCAN, Rand index, Homogeneity/completeness/V-measure, Silhouette Coefficient). scikit-learn user guide. https://scikit-learn.org/stable/modules/clustering.html
