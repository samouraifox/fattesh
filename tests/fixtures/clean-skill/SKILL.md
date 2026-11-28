---
name: pdf-tables
description: Extract tables from PDF files into CSV. Use when the user asks for tables from a PDF.
---
<!-- keep this section short -->
# PDF tables

⚠️ Large PDFs take a while.

1. Install the library: `pip install pdfplumber`
2. Run `python3 scripts/extract.py input.pdf out.csv`
3. Show the user the first rows of `out.csv` and ask if they want changes.
