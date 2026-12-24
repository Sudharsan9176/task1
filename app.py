from flask import Flask, jsonify, render_template, request

from analyzer import analyze_password, generate_suggestions
from database import get_history, init_db, is_password_reused, save_password

app = Flask(__name__)

# Ensure the SQLite table exists when the app starts.
init_db()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    username = (data.get("username") or "default").strip() or "default"

    result = analyze_password(password)
    reused = bool(password) and is_password_reused(password, username)
    result["reused"] = reused
    if reused:
        result["feedback"].insert(0, f"You have already used this password before for '{username}'.")
        result["score"] = min(result["score"], 20)

    return jsonify(result)


@app.route("/api/save", methods=["POST"])
def api_save():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    username = (data.get("username") or "default").strip() or "default"

    if not password:
        return jsonify({"saved": False, "message": "Please enter a password first."}), 400

    analysis = analyze_password(password)
    if analysis["score"] < 50:
        return jsonify({
            "saved": False,
            "message": "Password is too weak to save. Aim for at least a Moderate score (50+).",
        }), 400

    outcome = save_password(password, username)
    status_code = 200 if outcome["saved"] else 409
    return jsonify(outcome), status_code


@app.route("/api/generate", methods=["GET"])
def api_generate():
    return jsonify({"suggestions": generate_suggestions()})


@app.route("/api/history", methods=["GET"])
def api_history():
    username = request.args.get("username", "").strip() or None
    return jsonify({"history": get_history(username)})


if __name__ == "__main__":
    app.run(debug=True, port=5000)
