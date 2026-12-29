# External benchmarks: plan

Owner: Alexander Abakah. Reviewers: Emmanuel Adutwum, with Claude Code for the harness.
Target: results in `paper/data` by **15 March 2027**, so they can go into the IMC 2027 Cycle 2
submission (abstract 31 March, paper 7 April).

## Why

Every RQ1 number comes from a corpus whose cases and labels were written by the first author,
with the same AI assistant that wrote pqscope's rules. Blind relabeling (`~/pqscope-labeling`,
off-repo until every labeler has returned) addresses the labels. This plan addresses the
**cases**: does pqscope keep its lead on code that none of us wrote, labeled by people who
have never seen pqscope?

The question for the paper: *On benchmarks built independently of pqscope, how do its
precision and recall compare with the same competitors as RQ1, and how much do they drop from
the in-house corpus?*

## Rules (fixed before the first run)

1. **Freeze the scanner.** Before the first benchmark run, tag the commit as
   `external-freeze-v1` and record its hash in `eval/external/FREEZE`. Results are reported
   for that tag only. No change to `rules/`, `internal/discover/`, `internal/knowledge/` or
   `policies/` is allowed to affect them. Fixes that the benchmarks inspire go in after
   submission and are reported, if at all, as a separate, clearly labeled run.
2. **Write the mapping first.** For each benchmark, write down how its labels become
   `(file, line, algorithm family)` items, in `eval/external/<benchmark>/MAPPING.md`, and
   commit it **before** scoring any tool. A mapping that changes after results are seen has to
   be justified in that file's history.
3. **Run competitors identically.** Use the same pinned containers as RQ1 (`eval/run.sh`), and
   the same family mapping (`internal/eval`). A tool that cannot handle a benchmark's language is
   reported as not applicable, not as zero recall.
4. **Report everything.** Every benchmark we start goes in the paper or the appendix, including
   the ones where pqscope loses. Java is the expected weak spot (CBOMkit already beats pqscope
   there in RQ1).
5. **Precision only where it can be checked.** A misuse benchmark labels misuses, not every
   use, so an unmatched finding may be a real use the benchmark never labeled. Report
   precision and F1 only for benchmarks whose inventory is complete, or where every unmatched
   finding has been checked by hand. Otherwise report recall only and say why.
6. **Pilot data is not fresh data.** CryptoAPI-Bench, CamBench and the OWASP Benchmark were
   already used in an AI-assisted Java pilot (see below). They are reported separately as a
   pilot and never counted as unseen.
7. **No hand-typed numbers.** Results go to `paper/data/rqx_*.csv`, and `paper/gen.py` turns
   them into `\data{...}` macros, as for every other result.

## Pilot (already run)

Alexander ran an AI-assisted Java pilot on CryptoAPI-Bench, CamBench and the OWASP Benchmark
before this plan existed. It goes in `eval/external/pilot/`, with the pqscope commit it ran on,
each tool's raw output, the scoring script and a note on how AI tools were used. It is reported
in the appendix as a pilot, clearly separated from the formal evaluation, and it informed the
breakdowns below. If the pilot's pqscope commit differs from `external-freeze-v1` in `rules/`,
`internal/discover/` or `internal/knowledge/`, say so.

## Candidate benchmarks

Check each one's license, availability and label format before committing to it. Two kinds:

**A. Asset-inventory benchmarks.** These label which cryptography is present, the same task as
RQ1, so the mapping is direct. They come first.

| Benchmark | What it is | Check |
|---|---|---|
| Cryben | Synthetic corpus with a CycloneDX 1.7 CBOM ground truth built separately from its tool (Crypsy, arXiv 2608.04857); 197 occurrences | Is the corpus released? Which languages? It also compares with CBOMkit-hyperion on Go |
| CodeAnt CBOM benchmark | 1,715 crypto call sites across 19 repositories, 12 public; 11 tools scored | Vendor-run, so use only the 12 public repos and the published labels, and re-score every tool ourselves. Label format? |

**B. Misuse benchmarks.** These label *misuse* (weak cipher, constant IV, ECB mode, small key),
not presence. Every misuse case still names an algorithm, so the presence label can be derived.
The correct-use cases also name algorithms, so they become positives, not negatives. The
mapping is the risky part, so write it carefully.

| Benchmark | Language | Size | Notes |
|---|---|---|---|
| CryptoAPI-Bench (Afrose et al., SecDev'19 / TSE) | Java (JCA) | 171 cases (conference) / 181 (journal) | Use one version and cite it; includes correct-use cases |
| ApacheCryptoAPI-Bench | Java | 121 cases from 10 Apache projects | Real code, so it is the closest to "unseen environment" |
| CamBench (Schlichtig et al., MSR'22) | Java (JCA) | check | Was a registered report; confirm the released version |
| PyCryptoBench (Frantz et al., Cryptolation) | Python | 1,836 cases (full paper) / 228 (NDSS'22 poster) | Fills the Python gap; find the official repository |
| OWASP Benchmark (Java) | Java | weak-crypto and weak-hash categories only | Crypto is a small subset; only if time allows |

Formal evaluation, in order: Cryben and CodeAnt (if the public labels and licenses check out),
then ApacheCryptoAPI-Bench (real project code) and PyCryptoBench (Python). CryptoAPI-Bench,
CamBench and OWASP are pilot-only (rule 6). Cryben's paper says its corpus is in the
supplementary material on OSF; confirm the download and the license.

## Work breakdown

1. **Survey (first week of January).** For each candidate, record in `eval/external/SURVEY.md`:
   URL, license, commit or release to pin, languages, size and label format, and whether it fits.
   Pick 2 to 4.
2. **Freeze** (rule 1) as soon as the survey is done.
3. **Import.** `eval/external/<benchmark>/fetch.sh` downloads the pinned version (don't vendor
   large third-party code into the repo). Write `MAPPING.md` and a converter that emits
   `labels.yaml` in the RQ1 corpus format (`testdata/corpus/README.md`), so `pqscope eval` can
   score it without new scoring code.
4. **Run and score.** Run `eval/run.sh` against each converted benchmark, then
   `pqscope eval --corpus <converted> --runs <out> --out paper/data`, then cross-check with
   `eval/score.py`, as for RQ1. Claude Code can do the harness wiring.
5. **Breakdowns.** Report these for every tool on every benchmark:
   - **Recall by call style:** *direct* (the algorithm is named at the call site) versus
     *indirect* (passed through a variable, a constant, a parameter or another file). Tag each
     converted label as `direct` or `indirect` in the converter, following a rule written in
     `MAPPING.md` before scoring. The pilot showed this is where tools differ most, and RQ1's
     misses are all indirect.
   - **Coverage:** how many of the benchmark's files each tool actually processed, from its own
     output or logs, next to the total. In the pilot CBOMkit-action indexed nine more files after
     a file was renamed, so file naming can change a tool's score without any change in its
     analysis. Record any such sensitivity.
6. **Spot-check the mapping.** Hand-check 30 random converted labels per benchmark against the
   benchmark's own description, and report the error rate.
7. **Write up.** Add a "Generalization" subsection to RQ1 (about half a page; the body has
   about 1.5 pages to spare), with a table of tool, benchmark, P, R and F1, plus one paragraph
   on what the drop from the in-house corpus means.

## What goes in the paper

- One table: each tool's recall (and precision where rule 5 allows) on each external benchmark,
  next to its RQ1 score, with the files each tool processed.
- Recall split into direct and indirect calls.
- The drop in pqscope's recall from the in-house corpus to the external benchmarks, stated
  plainly.
- Benchmarks where a competitor wins, named.
- The Generative AI appendix updated with who did this work and how AI tools were used, for
  the pilot and the formal evaluation alike.
- The pilot, in the appendix, labeled as a pilot.

## Open questions

- Cryben's and CodeAnt's availability and licenses decide whether part A happens at all.
- Misuse benchmarks are Java- and Python-only, so external coverage of Go, C and JS may be thin.
  Say so rather than stretching.
- Should the related-work section cite Crypsy/Cryben (arXiv 2608.04857) and the CodeAnt
  report regardless? It probably should. Check before submission.
