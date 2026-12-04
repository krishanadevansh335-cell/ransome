# Read Ransomware_Complete_Report.pdf if possible (extract text) or check scripts/tests
from pathlib import Path
try:
    import pypdf
    reader = pypdf.PdfReader("ransomware_notes/Ransomware_Complete_Report.pdf")
    text = ""
    for i, page in enumerate(reader.pages):
        t = page.extract_text() or ""
        text += f"\n--- Page {i+1} ---\n" + t
    with open("verification_output/extracted_pdf_text.txt", "w", encoding="utf-8") as f:
        f.write(text)
    print("Extracted PDF text, length:", len(text))
    # Search for ablation, latency, baseline
    for term in ["ablation", "28.6", "3.18", "12.45", "1250", "1,250", "destructive_activity_ratio", "single-threshold", "44.96", "80.43", "62.02", "trial", "500"]:
        cnt = text.lower().count(term.lower())
        print(f"PDF term count '{term}': {cnt}")
except Exception as e:
    print("Could not extract with pypdf:", e)
