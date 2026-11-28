import csv, sys
import pdfplumber

with pdfplumber.open(sys.argv[1]) as pdf, open(sys.argv[2], 'w', newline='') as out:
    w = csv.writer(out)
    for page in pdf.pages:
        for table in page.extract_tables():
            w.writerows(table)
