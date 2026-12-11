import os
import joblib
import pandas as pd


# =====================================================
# Model Path
# =====================================================

BASE_DIR = os.path.dirname(
    os.path.abspath(__file__)
)

MODEL_PATH = os.path.join(
    BASE_DIR,
    "risk_model.pkl"
)


model = None


# =====================================================
# Feature Schema
# =====================================================

FEATURES = [
    "failed_attempts",
    "abuse_score",
    "vt_malicious",
    "campaign",
    "previous_incidents"
]


# =====================================================
# Load ML Model
# =====================================================

def load_model():

    global model

    if model is None:

        if not os.path.exists(MODEL_PATH):

            raise FileNotFoundError(
                f"ML model not found: {MODEL_PATH}"
            )

        model = joblib.load(
            MODEL_PATH
        )

    return model


# =====================================================
# ML Risk Prediction
# =====================================================

def predict_risk(
    failed_attempts,
    abuse_score,
    vt_malicious,
    campaign,
    previous_incidents
):

    loaded_model = load_model()

    # -------------------------------------------------
    # Normalize inputs
    # -------------------------------------------------

    failed_attempts = float(
        failed_attempts or 0
    )

    abuse_score = float(
        abuse_score or 0
    )

    vt_malicious = float(
        vt_malicious or 0
    )

    campaign = float(
        campaign or 0
    )

    previous_incidents = float(
        previous_incidents or 0
    )

    # -------------------------------------------------
    # Build exactly the same feature schema
    # used during model training
    # -------------------------------------------------

    features = pd.DataFrame(
        [[
            failed_attempts,
            abuse_score,
            vt_malicious,
            campaign,
            previous_incidents
        ]],
        columns=FEATURES
    )

    # -------------------------------------------------
    # Optional safety check
    # -------------------------------------------------

    if hasattr(
        loaded_model,
        "feature_names_in_"
    ):

        expected = list(
            loaded_model.feature_names_in_
        )

        if expected != FEATURES:

            raise ValueError(
                "ML model feature mismatch.\n"
                f"Expected by model: {expected}\n"
                f"AgentSOC-X provides: {FEATURES}"
            )

    # -------------------------------------------------
    # Prediction
    # -------------------------------------------------

    prediction = loaded_model.predict(
        features
    )

    ml_risk = float(
        prediction[0]
    )

    # -------------------------------------------------
    # Keep score inside 0-100
    # -------------------------------------------------

    ml_risk = max(
        0.0,
        min(
            ml_risk,
            100.0
        )
    )

    return round(
        ml_risk,
        2
    )


# =====================================================
# Debug / Direct Test
# =====================================================

if __name__ == "__main__":

    test_result = predict_risk(

        failed_attempts=15,

        abuse_score=100,

        vt_malicious=9,

        campaign=0,

        previous_incidents=0

    )

    print()
    print(
        "=============================================="
    )
    print(
        "AgentSOC-X ML Risk Predictor Test"
    )
    print(
        "=============================================="
    )

    print(
        f"Failed Attempts       : 15"
    )

    print(
        f"AbuseIPDB Score       : 100"
    )

    print(
        f"VirusTotal Malicious  : 9"
    )

    print(
        f"Campaign              : 0"
    )

    print(
        f"Previous Incidents    : 0"
    )

    print(
        "----------------------------------------------"
    )

    print(
        f"ML Risk Score         : {test_result}"
    )

    print(
        "=============================================="
    )
