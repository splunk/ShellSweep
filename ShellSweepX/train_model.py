"""Reproducible local ShellSweepX TF-IDF/logistic-regression model trainer.

Only explicitly listed, authorized UTF-8 corpus files are read as inert text.
No network, execution, legacy pickle loading, or automatic model deployment.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import platform
import tempfile

import joblib
import numpy
import scipy
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix

STOP_WORDS = ["width", "td", "int", "value", "file", "void", "public", "tablecell", "if", "string"]
MAX_FILE = 1024 * 1024
MAX_ROWS = 100000
MAX_TOTAL = 1024 * 1024 * 1024
MAX_MANIFEST = 32 * 1024 * 1024


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def runtime_versions():
    return {"python": platform.python_version(), "scikit_learn": sklearn.__version__,
            "numpy": numpy.__version__, "scipy": scipy.__version__, "joblib": joblib.__version__}


def read_bounded(path, limit):
    if not path.is_file() or path.is_symlink():
        raise ValueError("expected a regular non-symlink file")
    with path.open("rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError("size cap exceeded")
    return data


def corpus_path(root, value):
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        raise ValueError("invalid relative path")
    rel = PurePosixPath(value)
    if rel.is_absolute() or any(p in ("", ".", "..") for p in value.split("/")):
        raise ValueError("path escapes the approved corpus")
    candidate = root
    for component in rel.parts:
        candidate = candidate / component
        if candidate.is_symlink():
            raise ValueError("symlink corpus paths are prohibited")
    if not candidate.resolve(strict=True).is_relative_to(root):
        raise ValueError("path escapes the approved corpus")
    return candidate


def load_corpus(root, manifest):
    root = Path(root).resolve(strict=True)
    if not root.is_dir() or root == root.parent:
        raise ValueError("explicit corpus directory is required")
    raw = read_bounded(Path(manifest), MAX_MANIFEST)
    records = json.loads(raw)
    if not isinstance(records, list) or not 4 <= len(records) <= MAX_ROWS:
        raise ValueError("manifest must contain 4–100000 labeled records")
    splits = {"train": ([], []), "validation": ([], [])}
    groups, digests, paths = {}, set(), set()
    total = 0
    actual = []
    for rec in records:
        expected = {"path", "label", "split", "group", "sha256"}
        if not isinstance(rec, dict) or set(rec) != expected:
            raise ValueError("each row requires path, label, split, group and sha256")
        label, split, group = rec["label"], rec["split"], rec["group"]
        if type(label) is not int or label not in (0, 1) or split not in splits:
            raise ValueError("invalid label or split")
        if not isinstance(group, str) or not group.strip() or len(group) > 200:
            raise ValueError("a nonempty family/source group is required")
        if group in groups and groups[group] != split:
            raise ValueError("group leakage across train and validation")
        groups[group] = split
        path = corpus_path(root, rec["path"])
        if path in paths:
            raise ValueError("duplicate corpus path")
        paths.add(path)
        data = read_bounded(path, MAX_FILE)
        total += len(data)
        if total > MAX_TOTAL:
            raise ValueError("total corpus byte cap exceeded")
        digest = sha256(data)
        if digest != rec["sha256"]:
            raise ValueError("manifest SHA-256 does not match the file")
        if digest in digests:
            raise ValueError("duplicate content; remove duplicates before splitting")
        digests.add(digest)
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ValueError("corpus must contain valid UTF-8 text") from exc
        actual.append((split, rec["path"], label, group, digest, text))
    for split, _, label, _, _, text in sorted(actual, key=lambda row: (row[0], row[1])):
        splits[split][0].append(text)
        splits[split][1].append(label)
    for split, (_, labels) in splits.items():
        if set(labels) != {0, 1}:
            raise ValueError(f"{split} must contain both classes")
    return splits, sha256(raw), total


def train(corpus_root, manifest, output_dir, seed=42, fixture_only=False):
    output = Path(output_dir).expanduser().absolute()
    if output.exists() or output.is_symlink():
        raise FileExistsError("refusing to overwrite existing artifacts")
    output.parent.mkdir(parents=True, exist_ok=True)
    (splits, manifest_digest, corpus_bytes) = load_corpus(corpus_root, manifest)
    train_text, train_labels = splits["train"]
    val_text, val_labels = splits["validation"]
    # Preserve the previous feature/model family; fit vocabulary only on train.
    vectorizer = TfidfVectorizer(max_features=5000, stop_words=STOP_WORDS)
    classifier = LogisticRegression(random_state=seed, max_iter=1000)
    classifier.fit(vectorizer.fit_transform(train_text), train_labels)
    predictions = classifier.predict(vectorizer.transform(val_text))
    counts = {s: {"benign": labels.count(0), "webshell": labels.count(1)}
              for s, (_, labels) in splits.items()}
    result = {
        "format": "shellsweep-model-v1",
        "purpose": "synthetic_fixture_only" if fixture_only else "review_candidate",
        "deployment_approved": False,
        "versions": runtime_versions(),
        "training": {"seed": seed, "max_features": 5000, "max_iter": 1000,
                     "manifest_sha256": manifest_digest, "corpus_bytes": corpus_bytes,
                     "split_counts": counts},
        "validation": {
            "confusion_matrix_labels": [0, 1],
            "confusion_matrix": confusion_matrix(val_labels, predictions, labels=[0, 1]).tolist(),
            "classification_report": classification_report(
                val_labels, predictions, labels=[0, 1], target_names=["benign", "webshell"],
                output_dict=True, zero_division=0),
        },
        "artifacts": {},
    }
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".shellsweep-training-") as tmp:
        stage = Path(tmp) / "result"
        stage.mkdir()
        for name, value in (("model.pkl", classifier), ("vectorizer.pkl", vectorizer)):
            path = stage / name
            joblib.dump(value, path, compress=3)
            result["artifacts"][name] = sha256(read_bounded(path, 32 * 1024 * 1024))
        (stage / "model_manifest.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        if output.exists():
            raise FileExistsError("refusing to overwrite existing artifacts")
        stage.rename(output)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--corpus-root", required=True)
    p.add_argument("--manifest", required=True)
    p.add_argument("--output-dir", required=True)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--fixture-only", action="store_true")
    args = p.parse_args()
    result = train(args.corpus_root, args.manifest, args.output_dir, args.seed, args.fixture_only)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
