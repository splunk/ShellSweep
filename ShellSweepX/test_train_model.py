"""No real webshells or legacy models are used in this validation."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from train_model import train
from model_artifacts import load_verified_models


def make_fixture(root):
    samples = [
        ("train", 0, "train-page-1", "html green harmless public page"),
        ("train", 0, "train-page-2", "html green peaceful welcome"),
        ("train", 1, "train-fruit-1", "orange purple apple fruit"),
        ("train", 1, "train-fruit-2", "orange purple banana orchard"),
        ("validation", 0, "val-page", "html green harmless greeting"),
        ("validation", 1, "val-fruit", "orange purple pear orchard"),
    ]
    records = []
    for i, (split, label, group, content) in enumerate(samples):
        name = f"fixture-{i}.txt"
        path = root / name
        data = content.encode()
        path.write_bytes(data)
        records.append({"path": name, "label": label, "split": split, "group": group,
                        "sha256": hashlib.sha256(data).hexdigest()})
    return records


class ModernTrainerTest(unittest.TestCase):
    def test_training_and_verified_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "corpus"
            root.mkdir()
            records = make_fixture(root)
            manifest = Path(tmp) / "manifest.json"
            manifest.write_text(json.dumps(records))
            output = Path(tmp) / "output"
            result = train(root, manifest, output, fixture_only=True)
            self.assertEqual(result["validation"]["confusion_matrix"], [[1, 0], [0, 1]])
            self.assertFalse(result["deployment_approved"])
            approved = hashlib.sha256((output / "model_manifest.json").read_bytes()).hexdigest()
            with patch("joblib.load") as load:
                with self.assertRaisesRegex(ValueError, "approved SHA-256"):
                    load_verified_models(output, "0" * 64, allow_fixture=True)
                load.assert_not_called()
            with self.assertRaisesRegex(ValueError, "fixture model"):
                load_verified_models(output, approved)
            clf, vec = load_verified_models(output, approved, allow_fixture=True)
            self.assertEqual(clf.predict(vec.transform(["html green harmless", "orange purple fruit"])).tolist(), [0, 1])
            with self.assertRaises(FileExistsError):
                train(root, manifest, output, fixture_only=True)
            (output / "model.pkl").write_bytes(b"synthetic tamper")
            with patch("joblib.load") as load:
                with self.assertRaisesRegex(ValueError, "checksum"):
                    load_verified_models(output, approved, allow_fixture=True)
                load.assert_not_called()

    def test_manifest_leakage_and_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "corpus"
            root.mkdir()
            records = make_fixture(root)
            manifest = Path(tmp) / "manifest.json"
            records[-1]["group"] = records[0]["group"]
            manifest.write_text(json.dumps(records))
            with self.assertRaisesRegex(ValueError, "group leakage"):
                train(root, manifest, Path(tmp) / "out", fixture_only=True)
            records = make_fixture(root)
            records[-1]["sha256"] = "0" * 64
            manifest.write_text(json.dumps(records))
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                train(root, manifest, Path(tmp) / "out", fixture_only=True)


if __name__ == "__main__":
    unittest.main()
