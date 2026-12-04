import joblib
base_model = joblib.load("ml_model/models/layer3_model.joblib")
print("Features seen at fit time:")
print(base_model.feature_names_in_)
