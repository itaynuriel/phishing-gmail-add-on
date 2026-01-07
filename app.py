from flask import Flask, request, jsonify
from detector.analyzer import analyze_email

app = Flask(__name__)

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"}), 200


@app.route("/scan", methods=["POST"])
def scan_email():
    data = request.get_json()

    if not data:
        return jsonify({"error": "Invalid JSON"}), 400

    required_fields = ["subject", "from", "body"]
    for field in required_fields:
        if field not in data:
            return jsonify({"error": f"Missing field: {field}"}), 400

    result = analyze_email(data)

    return jsonify(result), 200


if __name__ == "__main__":
    app.run(debug=True)
