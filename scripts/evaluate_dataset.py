#!/usr/bin/env python3
"""Evaluate the current model recipe on a dataset collected by integration/collect_dataset.py.

Usage: python scripts/evaluate_dataset.py [data/FlowStatsfile.csv]

Reports, for RandomForest with the params from ml_service/config.py:
  * random stratified split (what ml_service/train.py does today)
  * grouped split by 'round' (StratifiedGroupKFold) -> attacks of unseen rounds
  * the same with class_weight='balanced'
  * recall per attack_type and false positives per benign 'mode'
Standalone on purpose (only pandas/sklearn): runs on a laptop without the service config.
"""
import sys
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split, StratifiedGroupKFold, cross_val_predict
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

FEATURES = ['tp_src', 'tp_dst', 'ip_proto', 'icmp_code', 'icmp_type',
            'packet_count_per_second', 'byte_count_per_second', 'avg_packet_size']
RF = dict(n_estimators=100, criterion='entropy', max_depth=10, min_samples_split=5,
          min_samples_leaf=2, random_state=42, n_jobs=-1)


def model(**extra):
    return Pipeline([('s', StandardScaler()), ('c', RandomForestClassifier(**RF, **extra))])


def line(name, y, p):
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    print(f"{name:<34} acc={accuracy_score(y, p):.4f} prec={precision_score(y, p, zero_division=0):.3f} "
          f"rec={recall_score(y, p):.3f} f1={f1_score(y, p):.3f}  TN={tn} FP={fp} FN={fn} TP={tp}")


def breakdown(df, p):
    d = df.assign(pred=p)
    a = d[d.label == 1].groupby('attack_type').apply(
        lambda g: pd.Series({'n': len(g), 'recall': (g.pred == 1).mean(),
                             'missed_pps_med': g.loc[g.pred == 0, 'packet_count_per_second'].median()}))
    print('  recall by attack_type:\n' + a.to_string().replace('\n', '\n    '))
    b = d[d.label == 0]
    print(f"  false positives: {int((b.pred == 1).sum())} of {len(b)} benign rows "
          f"(during benign phase: {int(((b.pred == 1) & (b['mode'] == 'benign')).sum())}, "
          f"background during attack: {int(((b.pred == 1) & (b['mode'] == 'attack')).sum())})")


def main(path):
    df = pd.read_csv(path)
    df = df[df.label.isin([0, 1])].reset_index(drop=True)
    X, y = df[FEATURES].values.astype(float), df.label.values
    print(f"{path}: {len(df)} rows, {y.sum()} attack ({y.mean():.1%}), rounds={df['round'].nunique()}")

    # 1) random split, exactly like ml_service/train.py
    idx_tr, idx_te = train_test_split(np.arange(len(df)), test_size=0.25, random_state=42, stratify=y)
    p = model().fit(X[idx_tr], y[idx_tr]).predict(X[idx_te])
    line('A random split (current train.py)', y[idx_te], p)
    breakdown(df.iloc[idx_te], p)

    # 2) grouped by round: test rounds never seen in training
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    for name, m in [('B group-by-round 5-fold', model()),
                    ('C group-by-round + balanced', model(class_weight='balanced_subsample'))]:
        p = cross_val_predict(m, X, y, cv=cv, groups=df['round'])
        line(name, y, p)
        breakdown(df, p)

    # 3) threshold sweep on out-of-fold probabilities (balanced model)
    proba = cross_val_predict(model(class_weight='balanced_subsample'), X, y, cv=cv,
                              groups=df['round'], method='predict_proba')[:, 1]
    print('  threshold sweep (C):')
    for t in (0.5, 0.4, 0.3, 0.2, 0.1):
        q = (proba >= t).astype(int)
        print(f"    t={t:.1f} prec={precision_score(y, q, zero_division=0):.3f} "
              f"rec={recall_score(y, q):.3f} f1={f1_score(y, q):.3f} FP={int(((q == 1) & (y == 0)).sum())}")


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'data/FlowStatsfile.csv')
