# Exhibit Zero

A small Flask app with three interactive zero-knowledge-proof demos, styled as a "case file" you open one exhibit at a time.

## Exhibits
- **A — The Shroud Pool**: a miniature Tornado-Cash-style privacy mixer (commitments, nullifiers, double-spend and forgery attacks).
- **B — Passcode Interrogation**: a cut-and-choose challenge/response proof of knowledge of a 4-digit passcode.
- **C — The Anonymity Set**: a Merkle tree membership proof over 10 deposits, with a negative (tampered-leaf) test.

## Run it
```bash
pip install flask
python app.py
```
Then open http://127.0.0.1:5000

## Structure
```
app.py                 Flask routes
core/mixer.py           Exhibit A logic
core/passcode.py        Exhibit B logic
core/merkle.py           Exhibit C logic
templates/index.html    Page markup
static/style.css        Dossier/case-file visual design
static/script.js        Wires buttons to the API, renders reports & stamps
```
