# Check feature schema groups
with open("ml_model/feature_extraction/feature_schema.py", "r", encoding="utf-8") as f:
    schema_code = f.read()

print("Length of feature_schema.py:", len(schema_code))
print(schema_code[:2000])
