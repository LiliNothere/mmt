import sys, numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_validate
from sklearn.metrics import confusion_matrix, recall_score, precision_score
F=['tp_src','tp_dst','ip_proto','icmp_code','icmp_type','packet_count_per_second','byte_count_per_second','avg_packet_size']
P=dict(n_estimators=100,criterion='entropy',max_depth=10,min_samples_split=5,min_samples_leaf=2,random_state=42,n_jobs=-1)
df=pd.read_csv(sys.argv[1] if len(sys.argv) > 1 else "data/FlowStatsfile.csv")
def run(name,d):
    X=d[F].values.astype(float); y=d.label.values
    Xtr,Xte,ytr,yte=train_test_split(X,y,test_size=0.25,random_state=42,stratify=y)
    m=Pipeline([('s',StandardScaler()),('c',RandomForestClassifier(**P))]).fit(Xtr,ytr); p=m.predict(Xte)
    tn,fp,fn,tp=confusion_matrix(yte,p).ravel()
    cv=cross_validate(Pipeline([('s',StandardScaler()),('c',RandomForestClassifier(**P))]),X,y,cv=StratifiedKFold(5,shuffle=True,random_state=42),scoring=['recall','precision','f1'])
    print(f"{name}: n={len(d)} pos={y.sum()} | holdout TN={tn} FP={fp} FN={fn} TP={tp} recall={recall_score(yte,p):.3f} prec={precision_score(yte,p,zero_division=0):.3f} | 5-fold recall={cv['test_recall'].mean():.3f}±{cv['test_recall'].std():.3f} prec={cv['test_precision'].mean():.3f} f1={cv['test_f1'].mean():.3f}")
run('A baseline',df)
for t in (10,50):
    run(f'B drop label1 pps<{t}',df[~((df.label==1)&(df.packet_count_per_second<t))])
run('C relabel pps<50 ->0',df.assign(label=np.where((df.label==1)&(df.packet_count_per_second<50),0,df.label)))
