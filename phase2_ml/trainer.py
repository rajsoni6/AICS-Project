import json, os
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler
from config.logger import logger
from config.config import DATASETS_DIR, MODELS_DIR, MODEL_FILE, SCALER_FILE, LABEL_FILE, TEST_SIZE, RANDOM_STATE
from datasets.synthetic_generator import FEATURES

FEATURE_COLS = list(FEATURES)

class ModelTrainer:
    def __init__(self):
        self.encoder = LabelEncoder()
        self.model = None
        os.makedirs(MODELS_DIR, exist_ok=True)

    def load_data(self):
        path = os.path.join(DATASETS_DIR, "final_dataset.csv")
        if not os.path.exists(path):
            raise FileNotFoundError(f"Dataset not found: {path}")
        df = pd.read_csv(path)
        missing = [c for c in FEATURE_COLS + ["owasp_label"] if c not in df.columns]
        if missing: raise ValueError(f"Dataset is missing required columns: {missing}")
        X = df[FEATURE_COLS].apply(pd.to_numeric, errors="coerce").replace([np.inf,-np.inf],np.nan)
        y = self.encoder.fit_transform(df["owasp_label"].astype(str))
        logger.info(f"[TRAIN] Loaded {len(df)} rows, {len(FEATURE_COLS)} recon features, {len(self.encoder.classes_)} labels")
        return X.to_numpy(dtype=float), y

    def build_model(self):
        rf = Pipeline([("imputer",SimpleImputer(strategy="median")),("classifier",RandomForestClassifier(n_estimators=300,max_depth=15,min_samples_split=3,class_weight="balanced",random_state=RANDOM_STATE,n_jobs=-1))])
        lr = Pipeline([("imputer",SimpleImputer(strategy="median")),("scaler",StandardScaler()),("classifier",LogisticRegression(max_iter=2000,class_weight="balanced",C=1.0,random_state=RANDOM_STATE))])
        return VotingClassifier(estimators=[("rf",rf),("lr",lr)],voting="soft",weights=[1,1],n_jobs=1)

    def train(self):
        X,y=self.load_data()
        X_train,X_test,y_train,y_test=train_test_split(X,y,test_size=TEST_SIZE,random_state=RANDOM_STATE,stratify=y)
        evaluator=self.build_model(); evaluator.fit(X_train,y_train)
        pred=evaluator.predict(X_test); accuracy=accuracy_score(y_test,pred)
        logger.info(f"[TRAIN] Stratified holdout accuracy: {accuracy*100:.2f}%")
        logger.info("[TRAIN] Holdout report:\n"+classification_report(y_test,pred,target_names=self.encoder.classes_,zero_division=0))
        # Production artifact is fit once on the complete labeled dataset, then loaded by the app.
        self.model=self.build_model(); self.model.fit(X,y)
        joblib.dump(self.model,MODEL_FILE); joblib.dump(None,SCALER_FILE); joblib.dump(self.encoder,LABEL_FILE)
        meta={"accuracy":round(float(accuracy),4),"cv_accuracy":None,"features":FEATURE_COLS,"labels":list(self.encoder.classes_),"model_type":"SoftVoting(RandomForest-300 + LogisticRegression)","trained_on":pd.Timestamp.now().isoformat(timespec="seconds"),"training_rows":int(len(X)),"feature_count":len(FEATURE_COLS),"dataset":"datasets/final_dataset.csv","dataset_is_synthetic":True,"holdout_size":TEST_SIZE}
        with open(os.path.join(MODELS_DIR,"model_meta.json"),"w",encoding="utf-8") as f: json.dump(meta,f,indent=2)
        logger.info(f"[TRAIN] Saved reusable model to {MODEL_FILE}")
        return accuracy

if __name__ == "__main__":
    ModelTrainer().train()
