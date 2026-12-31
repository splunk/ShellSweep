"""Reconstruct compatible models from reviewed numeric export; no legacy pickle load."""
import hashlib, json, pathlib, sys
import joblib, numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
import platform, scipy, sklearn

def runtime_versions():
    return {'python':platform.python_version(),'scikit_learn':sklearn.__version__,'numpy':np.__version__,'scipy':scipy.__version__,'joblib':joblib.__version__}
source=pathlib.Path(sys.argv[1])
assert source.stat().st_size < 16*1024*1024
d=json.loads(source.read_text())
assert d["source_sklearn"] == "1.3.0"
assert d["source_hashes"] == {"model.pkl":"8bc37087c7ff2a3a31ade8dd9dfe163a0fa088152b200214af3a9cb3223302ce","vectorizer.pkl":"4c440bf28f2778df48268327d8a744a213d2067e452d2625404c2a9072cf1675"}
p=d["params"]
allowed=set(TfidfVectorizer().get_params(deep=False))
assert set(p) <= allowed and p["preprocessor"] is None and p["tokenizer"] is None and p["analyzer"]=="word"
assert p["dtype"] in ("float32","float64")
p["dtype"]=np.dtype(p["dtype"]).type
# JSON preserves the two integers but converts the original tuple into a list.
ngram=p["ngram_range"]
assert isinstance(ngram,list) and len(ngram)==2 and all(type(i) is int for i in ngram) and 1<=ngram[0]<=ngram[1]<=5
p["ngram_range"]=tuple(ngram)
vocab=d["vocabulary"]; n=len(vocab)
assert 0<n<=5000 and all(type(i) is int for i in vocab.values()) and set(vocab.values())==set(range(n))
assert d["classes"]==[0,1]
idf=np.asarray(d["idf"],dtype=p["dtype"]); coef=np.asarray(d["coef"],dtype=np.float64); intercept=np.asarray(d["intercept"],dtype=np.float64)
assert idf.shape==(n,) and coef.shape==(1,n) and intercept.shape==(1,)
assert np.all(np.isfinite(idf)) and np.all(idf>0) and np.all(np.isfinite(coef)) and np.all(np.isfinite(intercept))
p["vocabulary"]=vocab
v=TfidfVectorizer(**p)
v.fit(["synthetic placeholder for fixed vocabulary"])
v.idf_=idf
m=LogisticRegression()
m.classes_=np.asarray(d["classes"])
m.coef_=coef
m.intercept_=intercept
m.n_features_in_=n
m.n_iter_=np.asarray(d["iterations"],dtype=np.int32)
x=v.transform(d["fixtures"]); pr=m.predict_proba(x)
np.testing.assert_allclose(x.toarray(),np.asarray(d["fixture_vectors"]),rtol=1e-7,atol=1e-8)
np.testing.assert_allclose(pr,np.asarray(d["fixture_probabilities"]),rtol=1e-7,atol=1e-8)
np.testing.assert_array_equal(m.predict(x),d["fixture_labels"])
root=pathlib.Path(sys.argv[2])
assert root.is_dir() and not root.is_symlink()
joblib.dump(m,root/"model.pkl",compress=3)
joblib.dump(v,root/"vectorizer.pkl",compress=3)
digests={name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in ("model.pkl","vectorizer.pkl")}
manifest={"format":"shellsweep-original-bridge-v1","purpose":"original_model_compatibility","versions":runtime_versions(),
          "artifacts":digests,"migration":{"method":"numeric compatibility bridge, not retraining","source_sklearn":"1.3.0","source_hashes":d["source_hashes"],
          "features":n,"benign_fixture_count":len(d["fixtures"]),"max_vector_delta":float(np.max(np.abs(x.toarray()-np.asarray(d["fixture_vectors"])))),
          "max_probability_delta":float(np.max(np.abs(pr-np.asarray(d["fixture_probabilities"])))),
          "accuracy_claim":False}}
raw=json.dumps(manifest,indent=2,sort_keys=True).encode()
(root/"model_manifest.json").write_bytes(raw)
m2=joblib.load(root/"model.pkl"); v2=joblib.load(root/"vectorizer.pkl")
np.testing.assert_allclose(m2.predict_proba(v2.transform(d["fixtures"])),pr,rtol=1e-7,atol=1e-8)
print("Verified original model migration; 5,000 preserved features and benign prediction parity; no retraining.")
print("Manifest SHA-256:",hashlib.sha256(raw).hexdigest())
