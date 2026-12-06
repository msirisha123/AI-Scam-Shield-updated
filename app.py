
from flask import Flask, render_template, request, jsonify
from detector import analyze_content

app = Flask(__name__)

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/analyze", methods=["POST"])
def analyze():
    data = request.get_json(silent=True) or {}
    content = (data.get("content") or "").strip()
    content_type = (data.get("content_type") or "message").strip().lower()

    if not content:
        return jsonify({"error": "Please enter a message, email, job offer, or URL."}), 400

    if len(content) > 10000:
        return jsonify({"error": "Please keep your input under 10,000 characters."}), 400

    result = analyze_content(content, content_type)
    return jsonify(result)

if __name__ == "__main__":
    app.run(debug=True)
