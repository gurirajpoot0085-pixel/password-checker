import re
import math


class PasswordAnalyzer:
    """Scores a password: length, variety, patterns, dictionary words,
    entropy (bits), and an estimated crack time."""

    def analyze(self, password):
        self.issues = []
        self.components = []
        self.suggestions = []

        if not password:
            return {"error": "Password cannot be empty", "strength_score": 0}

        self._check_length(password)
        self._check_complexity(password)
        self._check_patterns(password)
        self._check_keyboard(password)
        self._check_dictionary(password)

        entropy = self._entropy(password)
        score = self._score()
        crack = self._crack_time(entropy)

        return {
            "password_length": len(password),
            "strength_score": round(score, 1),
            "entropy": round(entropy, 2),
            "crack_time": crack,
            "strength_rating": self._rating(score),
            "components": self.components,
            "issues": self.issues,
            "suggestions": self.suggestions,
        }

    def _check_length(self, p):
        n = len(p)
        if n < 6:
            self.issues.append({"type": "critical", "message": "Too short (under 6 characters)"})
            self.suggestions.append("Use at least 12 characters")
        elif n < 8:
            self.issues.append({"type": "high", "message": "Short (aim for 12+)"})
        elif n < 12:
            self.issues.append({"type": "medium", "message": "Acceptable, but 12+ is better"})
        elif n >= 16:
            self.components.append("Excellent length (16+ characters)")
        else:
            self.components.append("Good length (12+ characters)")

    def _check_complexity(self, p):
        lower = bool(re.search(r"[a-z]", p))
        upper = bool(re.search(r"[A-Z]", p))
        digit = bool(re.search(r"\d", p))
        special = bool(re.search(r"[^A-Za-z0-9]", p))
        if lower: self.components.append("Lowercase letters")
        if upper: self.components.append("Uppercase letters")
        if digit: self.components.append("Numbers")
        if special: self.components.append("Special characters")
        variety = sum([lower, upper, digit, special])
        if variety < 2:
            self.issues.append({"type": "critical", "message": "Very low character variety"})
            self.suggestions.append("Mix upper, lower, numbers, and symbols")
        elif variety < 3:
            self.issues.append({"type": "high", "message": "Limited character variety"})
        elif variety == 4:
            self.components.append("All character types present")

    def _check_patterns(self, p):
        low = p.lower()
        if re.search(r"(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|"
                     r"mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)", low):
            self.issues.append({"type": "high", "message": "Contains sequential letters"})
        if re.search(r"(012|123|234|345|456|567|678|789|890)", p):
            self.issues.append({"type": "high", "message": "Contains sequential numbers"})
        if re.search(r"(.)\1{2,}", p):
            self.issues.append({"type": "medium", "message": "Contains repeated characters"})
            self.suggestions.append("Avoid repeats like aaa or 111")

    def _check_keyboard(self, p):
        low = p.lower()
        for pat in ["qwerty", "asdfgh", "zxcvbn", "qazwsx", "1qaz", "qwe", "asd", "zxc"]:
            if pat in low:
                self.issues.append({"type": "high", "message": "Contains a keyboard pattern"})
                break

    def _check_dictionary(self, p):
        low = p.lower()
        common = ["password", "pass", "admin", "user", "root", "welcome",
                  "qwerty", "dragon", "master", "monkey", "abc123", "123456"]
        found = [w for w in common if w in low]
        if found:
            self.issues.append({"type": "high",
                                "message": f"Contains common word(s): {', '.join(found)}"})
            self.suggestions.append("Avoid common words and predictable substitutions")

    def _entropy(self, p):
        size = 0
        if re.search(r"[a-z]", p): size += 26
        if re.search(r"[A-Z]", p): size += 26
        if re.search(r"\d", p): size += 10
        if re.search(r"[^A-Za-z0-9]", p): size += 32
        return len(p) * math.log2(size) if size else 0

    def _score(self):
        score = 50
        score += len(self.components) * 10
        for i in self.issues:
            score -= {"critical": 15, "high": 10, "medium": 5, "low": 2}.get(i["type"], 0)
        return max(0, min(100, score))

    def _crack_time(self, entropy):
        rate = 1_000_000_000  # 1 billion guesses/sec
        seconds = (2 ** entropy) / (2 * rate)
        if seconds < 1: return "Less than a second"
        if seconds < 60: return f"{int(seconds)} seconds"
        if seconds < 3600: return f"{int(seconds/60)} minutes"
        if seconds < 86400: return f"{int(seconds/3600)} hours"
        if seconds < 86400*365: return f"{int(seconds/86400)} days"
        if seconds < 86400*365*100: return f"{int(seconds/(86400*365))} years"
        return "Millions of years"

    def _rating(self, score):
        if score >= 90: return "Very Strong"
        if score >= 70: return "Strong"
        if score >= 50: return "Moderate"
        if score >= 25: return "Weak"
        return "Very Weak"