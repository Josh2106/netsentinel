from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np
import pytest

from netsentinel.ml import evaluate, model, nslkdd

from conftest import make_kdd_frame


def test_load_adds_categories_and_limit_is_stratified(kdd_files: Path) -> None:
    df = nslkdd.load(kdd_files / "KDDTrain+.txt")
    assert len(df) == 1500
    assert set(df["category"]) == {"normal", "dos", "probe", "r2l", "u2r"}
    assert df["is_attack"].sum() == (df["category"] != "normal").sum()
    small = nslkdd.load(kdd_files / "KDDTrain+.txt", limit=150)
    assert 140 <= len(small) <= 160
    assert set(small["category"]) == set(df["category"])  # rare classes survive


def test_load_rejects_unknown_labels(tmp_path: Path) -> None:
    df = make_kdd_frame(10)
    df.loc[0, "label"] = "totally_new_attack"
    df.to_csv(tmp_path / "bad.txt", header=False, index=False)
    with pytest.raises(ValueError, match="unknown NSL-KDD labels"):
        nslkdd.load(tmp_path / "bad.txt")


def test_every_attack_maps_to_a_known_category() -> None:
    assert set(nslkdd.ATTACK_CATEGORIES.values()) == set(nslkdd.CATEGORY_ORDER)
    flow_cat, flow_num = nslkdd.FEATURE_SETS["flow"]
    assert set(flow_cat + flow_num) <= set(nslkdd.FEATURE_COLUMNS)
    full_cat, full_num = nslkdd.FEATURE_SETS["full"]
    assert len(full_cat + full_num) == 41


def test_threshold_helpers() -> None:
    y = np.array([0, 0, 0, 1, 1, 1])
    s = np.array([0.1, 0.2, 0.3, 0.7, 0.8, 0.9])
    t = model.threshold_max_f1(y, s)
    assert 0.3 < t <= 0.7
    assert model.threshold_for_fpr(y, s, 0.0) >= 0.7
    assert model.threshold_for_fpr(np.array([0, 1]), np.array([0.5, 0.5]), 0.0) == 1.0


@pytest.mark.parametrize("feature_set", ["flow", "full"])
def test_train_evaluate_save_load(kdd_files: Path, tmp_path: Path, feature_set: str) -> None:
    train_df = nslkdd.load(kdd_files / "KDDTrain+.txt")
    test_df = nslkdd.load(kdd_files / "KDDTest+.txt")
    bundle = model.train(train_df, feature_set=feature_set, n_estimators=10, seed=0)
    assert set(bundle.thresholds) == {"default", "max_f1", "fpr_1pct"}
    assert bundle.iforest_thresholds["max_f1"] == 0.5
    p = bundle.attack_probability(test_df)
    assert p.shape == (len(test_df),) and ((p >= 0) & (p <= 1)).all()
    records = [{str(k): v for k, v in r.items()} for r in test_df.head(20).to_dict("records")]
    iso = bundle.iforest_score(records)
    assert ((iso > 0) & (iso < 1)).all()

    path = bundle.save(tmp_path / "m.joblib")
    loaded = model.ModelBundle.load(path)
    assert np.allclose(loaded.attack_probability(test_df), p)

    res = evaluate.evaluate(loaded, test_df)
    assert res["feature_set"] == feature_set
    c = res["classifier"]
    # The synthetic data is easily separable, so this mainly checks the plumbing.
    assert c["roc_auc"] > 0.9
    assert set(c["per_class"]) == set(nslkdd.CATEGORY_ORDER)
    assert c["novel_attack_rows"] == sum(1 for lbl in test_df["label"] if lbl == "mscan")
    assert "mscan" in c["per_attack"] and not c["per_attack"]["mscan"]["seen_in_train"]
    cm = np.array(c["confusion"])
    assert cm.sum() == len(test_df)
    md = evaluate.render_markdown([res])
    assert "| RandomForest |" in md and "IsolationForest" in md and "Confusion matrix" in md


def test_train_rejects_bad_feature_set() -> None:
    with pytest.raises(ValueError, match="unknown feature set"):
        model.train(make_kdd_frame(100), feature_set="nope")


def test_bundle_load_rejects_foreign_files(tmp_path: Path) -> None:
    joblib.dump({"something": "else"}, tmp_path / "x.joblib")
    with pytest.raises(ValueError, match="not a netsentinel model"):
        model.ModelBundle.load(tmp_path / "x.joblib")
    joblib.dump({"version": model.BUNDLE_VERSION, "bundle": 42}, tmp_path / "y.joblib")
    with pytest.raises(ValueError, match="does not contain"):
        model.ModelBundle.load(tmp_path / "y.joblib")


def test_download_verifies_existing_files(tmp_path: Path) -> None:
    (tmp_path / "KDDTest+.txt").write_text("tampered")
    with pytest.raises(ValueError, match="checksum mismatch"):
        nslkdd.download(tmp_path, files=("KDDTest+.txt",))


def test_pinned_checksums_are_valid_sha256_hex() -> None:
    for name, digest in nslkdd.FILES.items():
        assert len(digest) == 64, name
        int(digest, 16)
