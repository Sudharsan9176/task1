import math
import re
import secrets
import string

COMMON_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789", "12345",
    "1234", "111111", "1234567", "dragon", "123123", "baseball",
    "abc123", "football", "monkey", "letmein", "shadow", "master",
    "666666", "qwertyuiop", "123321", "mustang", "1234567890",
    "michael", "654321", "superman", "1qaz2wsx", "7777777", "fuckyou",
    "121212", "000000", "qazwsx", "123qwe", "killer", "trustno1",
    "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter", "buster",
    "soccer", "harley", "batman", "andrew", "tigger", "sunshine",
    "iloveyou", "2000", "charlie", "robert", "thomas", "hockey",
    "ranger", "daniel", "starwars", "klaster", "112233", "george",
    "computer", "michelle", "jessica", "pepper", "1111", "zxcvbn",
    "555555", "11111111", "131313", "freedom", "777777", "pass",
    "maggie", "159753", "aaaaaa", "ginger", "princess", "joshua",
    "cheese", "amanda", "summer", "love", "ashley", "nicole",
    "chelsea", "biteme", "matthew", "access", "yankees", "987654321",
    "dallas", "austin", "thunder", "taylor", "matrix", "admin",
    "welcome", "password1", "password123", "admin123", "root", "toor",
}

PASSPHRASE_WORDS = [
    "amber", "anchor", "atlas", "badge", "bamboo", "beacon", "birch", "breeze",
    "canyon", "cedar", "cipher", "cloud", "cobalt", "comet", "coral", "crisp",
    "delta", "drift", "eagle", "ember", "falcon", "flint", "forest", "frost",
    "galaxy", "garden", "glacier", "granite", "harbor", "hazel", "horizon",
    "indigo", "island", "jasper", "kernel", "lagoon", "lantern", "meadow",
    "meteor", "nebula", "nectar", "oak", "obsidian", "olive", "orbit", "otter",
    "pebble", "phoenix", "pine", "planet", "prism", "quartz", "raven", "ridge",
    "river", "saffron", "sage", "sapphire", "shadow", "sierra", "silver",
    "solar", "spruce", "summit", "timber", "topaz", "torrent", "valley",
    "velvet", "vertex", "violet", "walnut", "willow", "zephyr",
]

SEQUENCES = [
    "0123456789",
    "9876543210",
    "abcdefghijklmnopqrstuvwxyz",
    "zyxwvutsrqponmlkjihgfedcba",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
]


def has_sequence(password: str, min_len: int = 4) -> bool:
    """Return True if the password contains an obvious keyboard or alphanumeric run."""
    lower = password.lower()
    for seq in SEQUENCES:
        for i in range(len(seq) - min_len + 1):
            if seq[i : i + min_len] in lower:
                return True
    return False


def has_repeated_chars(password: str, min_repeat: int = 3) -> bool:
    """Return True if any single character repeats consecutively."""
    return bool(re.search(r"(.)\1{" + str(min_repeat - 1) + r",}", password))


def calculate_entropy(password: str) -> float:
    """Estimate password entropy in bits based on character pool size and length."""
    if not password:
        return 0.0

    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 32

    if pool == 0:
        return 0.0

    return round(len(password) * math.log2(pool), 1)


def estimate_crack_time(entropy_bits: float) -> str:
    """Give a rough human-readable crack time assuming 10 billion guesses/sec."""
    if entropy_bits <= 0:
        return "Instant"

    guesses_per_sec = 1e10
    seconds = (2 ** entropy_bits) / (2 * guesses_per_sec)

    if seconds < 1:
        return "Less than a second"
    if seconds < 60:
        return f"{int(seconds)} seconds"
    if seconds < 3600:
        return f"{int(seconds // 60)} minutes"
    if seconds < 86400:
        return f"{int(seconds // 3600)} hours"
    if seconds < 86400 * 365:
        return f"{int(seconds // 86400)} days"

    years = seconds / (86400 * 365)
    if years < 1000:
        return f"{int(years)} years"
    if years < 1_000_000:
        return f"{int(years // 1000)} thousand years"
    if years < 1_000_000_000:
        return f"{int(years // 1_000_000)} million years"
    return "Billions of years"


def generate_suggestions(password: str = "", count: int = 3) -> list[dict]:
    """Generate cryptographically random password and passphrase alternatives."""
    suggestions = []

    # 1. High-entropy random password (16 chars)
    symbols = "!@#$%^&*()-_=+"
    all_chars = string.ascii_letters + string.digits + symbols
    required = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice(symbols),
    ]
    rest = [secrets.choice(all_chars) for _ in range(12)]
    chars = required + rest
    secrets.SystemRandom().shuffle(chars)
    suggestions.append({
        "label": "Strong Random (16 chars)",
        "value": "".join(chars),
    })

    # 2. Memorable passphrase (4 words + number + symbol)
    words = [secrets.choice(PASSPHRASE_WORDS).capitalize() for _ in range(4)]
    sep = secrets.choice(["-", "_", "."])
    num = str(secrets.randbelow(90) + 10)
    sym = secrets.choice("!@#$%&*")
    suggestions.append({
        "label": "Memorable Passphrase",
        "value": f"{sep.join(words)}{num}{sym}",
    })

    # 3. Extra-long random password (20 chars)
    if count >= 3:
        extra = [
            secrets.choice(string.ascii_uppercase),
            secrets.choice(string.ascii_lowercase),
            secrets.choice(string.digits),
            secrets.choice(symbols),
        ] + [secrets.choice(all_chars) for _ in range(16)]
        secrets.SystemRandom().shuffle(extra)
        suggestions.append({
            "label": "Maximum Security (20 chars)",
            "value": "".join(extra),
        })

    return suggestions[:count]


def analyze_password(password: str) -> dict:
    """Evaluate password length, complexity, uniqueness, and return feedback."""
    if not password:
        return {
            "score": 0,
            "strength": "Empty",
            "entropy": 0.0,
            "crack_time": "Instant",
            "checks": {
                "min_length": False,
                "recommended_length": False,
                "uppercase": False,
                "lowercase": False,
                "digit": False,
                "special": False,
                "not_common": True,
                "no_patterns": True,
            },
            "feedback": ["Enter a password to evaluate its strength."],
            "suggestions": generate_suggestions(),
        }

    length = len(password)
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(not c.isalnum() for c in password)

    lower_pw = password.lower()
    is_common = lower_pw in COMMON_PASSWORDS
    has_pattern = has_sequence(password) or has_repeated_chars(password)

    unique_ratio = len(set(password)) / length

    score = 0
    feedback = []

    # Length scoring
    if length >= 8:
        score += 20
    else:
        feedback.append("Use at least 8 characters (12+ is recommended).")

    if length >= 12:
        score += 15
    elif length >= 8:
        feedback.append("Consider making it 12 or more characters for better security.")

    if length >= 16:
        score += 10

    # Complexity scoring
    if has_upper:
        score += 10
    else:
        feedback.append("Add uppercase letters (A-Z).")

    if has_lower:
        score += 10
    else:
        feedback.append("Add lowercase letters (a-z).")

    if has_digit:
        score += 10
    else:
        feedback.append("Include at least one number (0-9).")

    if has_special:
        score += 15
    else:
        feedback.append("Include special characters (e.g., !@#$%^&*).")

    # Uniqueness scoring
    if unique_ratio >= 0.6 and not has_pattern:
        score += 10
    else:
        if has_pattern:
            feedback.append("Avoid sequential characters (like '1234' or 'abcd') or repeated characters.")
        elif unique_ratio < 0.6:
            feedback.append("Use a wider variety of unique characters.")

    # Penalties
    if is_common:
        score = min(score, 15)
        feedback.insert(0, "This is a very common password and can be guessed immediately.")

    if has_pattern and score > 30:
        score -= 15

    score = max(0, min(100, score))

    if score < 30:
        strength = "Very Weak"
    elif score < 50:
        strength = "Weak"
    elif score < 70:
        strength = "Moderate"
    elif score < 90:
        strength = "Strong"
    else:
        strength = "Very Strong"

    if not feedback:
        feedback.append("Great job! Your password meets all length, complexity, and uniqueness checks.")

    entropy = calculate_entropy(password)

    return {
        "score": score,
        "strength": strength,
        "entropy": entropy,
        "crack_time": estimate_crack_time(entropy),
        "checks": {
            "min_length": length >= 8,
            "recommended_length": length >= 12,
            "uppercase": has_upper,
            "lowercase": has_lower,
            "digit": has_digit,
            "special": has_special,
            "not_common": not is_common,
            "no_patterns": not has_pattern,
        },
        "feedback": feedback,
        "suggestions": generate_suggestions(password),
    }
