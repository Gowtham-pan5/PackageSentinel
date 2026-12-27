# DySec dataset integration

## What is being reused

PackageSentinel uses the public DySec research repository as a **PyPI label
source and research reference**, not as a drop-in PackageSentinel training
matrix.

- Repository: https://github.com/tanzirmehedi/DySec
- Paper: https://arxiv.org/abs/2503.00324
- DySec describes 14,271 PyPI packages, including 7,127 malicious samples,
  and 36 dynamic behavioral features.
- Its repository contains a combined package dataset workbook, separate
  trace-analysis material, and serialized model artifacts.

The published package-label workbook and the dynamic trace artifacts are
different data products. A package label alone does not contain the runtime
features required by PackageSentinel's current detector. Do not create
36-feature vectors by guessing values or filling unknown fields with zero.

## Import a reviewed label export

1. Obtain the DySec combined dataset from the official repository.
2. Review its workbook columns and export only the package name, label,
   optional version, and notes to CSV.
3. Keep the original source file outside Git unless its redistribution terms
   and size have been checked.
4. Run:

```bash
python scripts/import_dysec_labels.py /path/to/reviewed_dysec_labels.csv
```

The output is `dataset/processed/dysec_labels.json`. It records source
provenance and labels only. The importer rejects unknown labels, conflicting
duplicate labels, and non-PyPI ecosystems.

## Join labels to PackageSentinel features

The `attach_labels_to_feature_rows()` helper joins a reviewed label to an
independently extracted feature row using normalized package name and, when
available, version. Rows without a safe match are omitted. When multiple
versions have different labels, a feature row without a version is not joined.

This makes the training boundary explicit:

```text
DySec package labels ─┐
                      ├─ exact package/version join ─ labelled feature rows
PackageSentinel      ┘
feature extraction
```

Only after this join should a separate, versioned PyPI evaluation be trained.
Use package-disjoint and time-aware splits. Report class balance, precision,
recall, F1, false-positive rate, PR-AUC, ROC-AUC, and the exact dataset
provenance. Keep npm evaluation separate; DySec is a PyPI study and does not
validate npm detection.

## Security and research-integrity rules

- Do not load DySec `.pkl` or other serialized model artifacts as part of this
  importer. Deserializing untrusted model files can execute code.
- Do not copy DySec's reported accuracy into PackageSentinel's model card.
- Do not describe label-only data as a 36-feature matrix.
- Do not claim real-world PackageSentinel ML performance until the joined,
  feature-complete dataset has been independently evaluated.
- Keep the existing synthetic-fixture model clearly labelled as a baseline
  until a real dataset model has passed validation.
- The ML score remains advisory evidence; it must not independently ALLOW or
  BLOCK a package.

## Attribution

DySec is MIT-licensed in its public repository. Preserve the upstream
attribution and verify the license applies to any particular data artifact
before redistributing that artifact.
