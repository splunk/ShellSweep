"""Check actual packaged model and the real app's prediction route, using benign text only."""
import hashlib,json,pathlib,platform,sklearn,numpy,scipy,joblib
root=pathlib.Path("models")
m=json.loads((root/"model_manifest.json").read_text())
assert m["format"]=="shellsweep-original-bridge-v1"
assert m["purpose"]=="original_model_compatibility"
assert m["versions"]=={"python":platform.python_version(),"scikit_learn":sklearn.__version__,"numpy":numpy.__version__,"scipy":scipy.__version__,"joblib":joblib.__version__}
assert m["migration"]["features"]==5000 and m["migration"]["max_probability_delta"]<=1e-7
for name,digest in m["artifacts"].items():
    assert name in ("model.pkl","vectorizer.pkl") and hashlib.sha256((root/name).read_bytes()).hexdigest()==digest
assert set(m["artifacts"])=={"model.pkl","vectorizer.pkl"}
import run
fixture="<html><body>Catalog home</body></html>"
digest,verdict=run.predict_file_content(fixture)
assert digest==hashlib.sha256(fixture.encode()).hexdigest()
assert verdict in ("Webshell detected","File seems benign")
print("Actual packaged model and server prediction passed (benign input; no detection-accuracy claim).")
