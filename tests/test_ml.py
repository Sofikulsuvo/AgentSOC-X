from ml_models.risk_predictor import predict_risk


risk = predict_risk(
    failed_attempts=10,
    abuse_score=100,
    vt_malicious=3,
    campaign=1,
    previous_incidents=4
)


print(
    "ML Risk Score:",
    risk
)
