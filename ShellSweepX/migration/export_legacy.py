"""One-time offline export of the author's exact 2024 model; run only in the isolated legacy container."""
import hashlib, json, pathlib, sys
import joblib, numpy as np, sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

EXPECTED = {"model.pkl":"8bc37087c7ff2a3a31ade8dd9dfe163a0fa088152b200214af3a9cb3223302ce",
            "vectorizer.pkl":"4c440bf28f2778df48268327d8a744a213d2067e452d2625404c2a9072cf1675"}
FIXTURES = ["", "plain text", "<html><body>Welcome to our catalog</body></html>",
            "Monday Tuesday Wednesday", "public class Product { string Name; }",
            "<%@ Page Language=\"C#\" %><p>Customer service</p>",
            "<?php echo 'hello'; ?>", "body { color: blue; }",
            "<form><input name='email' /></form>", "Café résumé こんにちは"]
root=pathlib.Path("/legacy")
assert sklearn.__version__ == "1.3.0"
for name, digest in EXPECTED.items():
    assert hashlib.sha256((root/name).read_bytes()).hexdigest() == digest
m=joblib.load(root/"model.pkl")
v=joblib.load(root/"vectorizer.pkl")
assert type(m) is LogisticRegression and type(v) is TfidfVectorizer
p=v.get_params(deep=False)
assert p["preprocessor"] is None and p["tokenizer"] is None and p["analyzer"] == "word"
assert p["dtype"] in (np.float32, np.float64)
p["dtype"]=np.dtype(p["dtype"]).name
p["vocabulary"]=None
vocab={str(k):int(i) for k,i in v.vocabulary_.items()}
assert len(vocab) <= 5000 and set(vocab.values()) == set(range(len(vocab)))
assert m.classes_.tolist() == [0,1]
x=v.transform(FIXTURES)
d={"source_hashes":EXPECTED,"source_sklearn":sklearn.__version__,"params":p,
   "vocabulary":vocab,"idf":v.idf_.tolist(),"coef":m.coef_.tolist(),"intercept":m.intercept_.tolist(),
   "classes":m.classes_.tolist(),"iterations":m.n_iter_.tolist(),
   "fixtures":FIXTURES,"fixture_vectors":x.toarray().tolist(),
   "fixture_probabilities":m.predict_proba(x).tolist(),"fixture_labels":m.predict(x).tolist()}
print(json.dumps(d,allow_nan=False,separators=(",",":")))
