from flask import Blueprint, request, jsonify
from datetime import datetime
from io import StringIO
import csv
from app import db
from app.models import Analysis
from app.analyzer import PasswordAnalyzer

api_bp = Blueprint("api", __name__)
analyzer = PasswordAnalyzer()


@api_bp.route("/health", methods=["GET"])
def health_check():
    return jsonify({"status": "healthy", "version": "1.0.0",
                    "timestamp": datetime.utcnow().isoformat()})


@api_bp.route("/analyze", methods=["POST"])
def analyze_password():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    if not password:
        return jsonify({"error": "Password required"}), 400
    try:
        result = analyzer.analyze(password)
        row = Analysis(
            password_length=result.get("password_length"),
            strength_score=result.get("strength_score"),
            entropy=result.get("entropy"),
            crack_time=result.get("crack_time"),
        )
        row.set_components(result.get("components", []))
        row.set_issues(result.get("issues", []))
        row.set_suggestions(result.get("suggestions", []))
        db.session.add(row)
        db.session.commit()
        return jsonify(result), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@api_bp.route("/batch-analyze", methods=["POST"])
def batch_analyze():
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400
    file = request.files["file"]
    try:
        stream = StringIO(file.stream.read().decode("UTF8"), newline=None)
        reader = csv.DictReader(stream)
        results = []
        for row in reader:
            pwd = row.get("password", "")
            if pwd:
                r = analyzer.analyze(pwd)
                r["password_length"] = len(pwd)
                results.append(r)
        return jsonify({"analyses": results}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@api_bp.route("/stats", methods=["GET"])
def get_stats():
    total = Analysis.query.count()
    weak = Analysis.query.filter(Analysis.strength_score < 50).count()
    strong = Analysis.query.filter(Analysis.strength_score >= 80).count()
    avg = db.session.query(db.func.avg(Analysis.entropy)).scalar() or 0
    return jsonify({
        "total_analyses": total,
        "weak_passwords": weak,
        "strong_passwords": strong,
        "average_entropy": round(avg, 2),
    })