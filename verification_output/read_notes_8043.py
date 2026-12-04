# Check lines around 80.43 in ransomware3 - Windows PowerShell.txt
with open("ransomware_notes/ransomware3 - Windows PowerShell.txt", "r", encoding="utf-8", errors="ignore") as f:
    lines = f.readlines()

for idx, l in enumerate(lines, 1):
    if "80.43" in l or "44.96" in l or "62.02" in l or "ablat" in l.lower():
        print(f"Line {idx}: {l.rstrip()}")
        for j in range(max(0, idx-10), min(len(lines), idx+30)):
            print(f"  {j+1}: {lines[j].rstrip()}")
        print("="*60)
