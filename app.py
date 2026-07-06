import contextlib
import io
import secrets

from flask import Flask, jsonify, render_template, request

from core import mixer, passcode, merkle

app = Flask(__name__)


# ---------------------------------------------------------------------------
# Exhibit A — Shroud Pool mixer
# ---------------------------------------------------------------------------

@app.route("/api/mixer/run", methods=["POST"])
def run_mixer():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        mixer.demo_run()
    return jsonify({"log": buf.getvalue()})


# ---------------------------------------------------------------------------
# Exhibit B — Passcode interrogation
# ---------------------------------------------------------------------------

@app.route("/api/passcode/run", methods=["POST"])
def run_passcode():
    data = request.get_json(silent=True) or {}
    code = str(data.get("passcode", "4271"))
    rounds = int(data.get("rounds", 100))

    if not (code.isdigit() and len(code) == 4):
        return jsonify({"error": "Passcode must be exactly 4 digits."}), 400
    rounds = max(1, min(rounds, 500))

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        passcode.run_interrogation(real_passcode=code, rounds=rounds)
    return jsonify({"log": buf.getvalue()})


# ---------------------------------------------------------------------------
# Exhibit C — Anonymity set (Merkle tree)
# ---------------------------------------------------------------------------

@app.route("/api/merkle/build", methods=["POST"])
def build_merkle():
    deposits = [f"deposit-{i:03d}-{secrets.token_hex(3)}" for i in range(10)]
    tree = merkle.MerkleTree(deposits)
    app.config["_tree"] = tree
    app.config["_deposits"] = deposits
    return jsonify({"root": tree.root, "leaves": deposits})


@app.route("/api/merkle/prove", methods=["POST"])
def prove_merkle():
    data = request.get_json(silent=True) or {}
    leaf_index = int(data.get("leaf_index", 0))

    tree = app.config.get("_tree")
    deposits = app.config.get("_deposits")
    if tree is None:
        return jsonify({"error": "Build the anonymity set first."}), 400
    if not (0 <= leaf_index < len(deposits)):
        return jsonify({"error": "leaf_index out of range."}), 400

    path = tree.generate_proof(leaf_index)
    leaf_value = deposits[leaf_index]
    is_valid = merkle.verify_membership(leaf_value, path, tree.root)
    readable_path = [{"sibling": h[:16] + "...", "side": side} for h, side in path]

    return jsonify({
        "leaf_index": leaf_index,
        "leaf_value": leaf_value,
        "path": readable_path,
        "root": tree.root,
        "valid": is_valid,
    })


@app.route("/api/merkle/tamper", methods=["POST"])
def tamper_merkle():
    data = request.get_json(silent=True) or {}
    leaf_index = int(data.get("leaf_index", 0))

    tree = app.config.get("_tree")
    if tree is None:
        return jsonify({"error": "Build the anonymity set first."}), 400

    path = tree.generate_proof(leaf_index)
    fake_leaf = "forged-deposit-" + secrets.token_hex(2)
    is_valid = merkle.verify_membership(fake_leaf, path, tree.root)
    return jsonify({"fake_leaf": fake_leaf, "valid": is_valid})


@app.route("/")
def index():
    return render_template("index.html")


if __name__ == "__main__":
    app.run(debug=True)
